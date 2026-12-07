%%% ------------------------------------------------------------------
%%% @copyright 2018, Aeternity Anstalt
%%% @copyright 2026, herrie developers
%%%
%%% @doc Module encapsulating a Noise handshake state
%%%
%%% @end
%%% ------------------------------------------------------------------

-module(herrie_hs_state).

-export([ finalize/1
        , init/4
        , next_message/1
        , read_message/2
        , remote_keys/1
        , write_message/2]).

-include("herrie.hrl").

-type noise_role()  :: initiator | responder.
-type noise_dh()    :: dh25519 | dh448 | dhbp384 | dhbp512 | dhp384 | dhp521.
-type noise_token() :: s | e | ee | ss | es | se.
-type noise_split_state() :: #{ rx := herrie_cipher_state:state(),
                                tx := herrie_cipher_state:state(),
                                hs_hash := binary(),
                                final_state => state() }.

-type optional_keypair() :: undefined | herrie_keypair:keypair().
-type initial_keys() :: {optional_keypair(), optional_keypair(), optional_keypair(), optional_keypair()}.

-record(noise_hs, { ss                :: herrie_sym_state:state() | undefined
                  , s                 :: optional_keypair()
                  , e                 :: optional_keypair()
                  , rs                :: optional_keypair()
                  , re                :: optional_keypair()
                  , role = initiator  :: noise_role()
                  , dh = dh25519      :: noise_dh()
                  , msgs = []         :: [herrie_protocol:noise_msg()] }).

-opaque state() :: #noise_hs{}.
-export_type([noise_dh/0, noise_role/0, noise_split_state/0, noise_token/0, state/0]).

-spec init(Protocol :: herrie_protocol:protocol(), Role :: noise_role(),
           Prologue :: binary(), Keys :: initial_keys()) -> {ok, state()} | {error, term()}.
init(Protocol, Role, Prologue, {S, E, RS, RE}) ->
    SS0 = herrie_sym_state:init(Protocol),
    SS1 = herrie_sym_state:mix_hash(SS0, Prologue),
    HS = #noise_hs{ ss = SS1
                  , s = S, e = E, rs = RS, re = RE
                  , role = Role
                  , dh = herrie_protocol:dh(Protocol)
                  , msgs = herrie_protocol:msgs(Role, Protocol) },
    PreMsgs = herrie_protocol:pre_msgs(Role, Protocol),
    pre_mix(PreMsgs, HS).

pre_mix([], HS) -> {ok, HS};
pre_mix([{out, [s]} | Msgs], HS = #noise_hs{ s = S }) when S /= undefined ->
    pre_mix(Msgs, mix_hash(HS, herrie_keypair:pubkey(S)));
pre_mix([{out, [e]} | Msgs], HS = #noise_hs{ e = E }) when E /= undefined ->
    pre_mix(Msgs, mix_hash(HS, herrie_keypair:pubkey(E)));
pre_mix([{in, [s]} | Msgs], HS = #noise_hs{ rs = RS }) when RS /= undefined ->
    pre_mix(Msgs, mix_hash(HS, herrie_keypair:pubkey(RS)));
pre_mix([{in, [e]} | Msgs], HS = #noise_hs{ re = RE }) when RE /= undefined ->
    pre_mix(Msgs, mix_hash(HS, herrie_keypair:pubkey(RE)));
pre_mix(_Msg, _HS) ->
    {error, invalid_noise_setup}.

-spec finalize(HS :: state()) -> {ok, noise_split_state()} | {error, term()}.
finalize(HS = #noise_hs{ msgs = [], ss = SS, role = Role }) when SS =/= undefined ->
    {C1, C2} = herrie_sym_state:split(SS),
    HSHash   = herrie_sym_state:h(SS),
    FinalHS  = HS#noise_hs{ ss = undefined
                          , s = undefined
                          , e = undefined
                          , rs = undefined
                          , re = undefined },
    Final    = #{ hs_hash => HSHash, final_state => FinalHS },
    case Role of
        initiator -> {ok, Final#{ tx => C1, rx => C2 }};
        responder -> {ok, Final#{ rx => C1, tx => C2 }}
    end;
finalize(_) ->
    error({bad_state, finalize}).

-spec next_message(HS :: state()) -> in | out | done.
next_message(#noise_hs{ msgs = [{Dir, _} | _] }) -> Dir;
next_message(#noise_hs{ }) -> done.

-spec write_message(HS :: state(), PayLoad :: binary()) ->
        {ok, state(), binary()} | {error, term()}.
write_message(HS = #noise_hs{ msgs = [{out, Msg} | Msgs] }, PayLoad) ->
    case write_message(HS#noise_hs{ msgs = Msgs }, Msg, <<>>) of
        {ok, HS1, MsgBuf1} ->
            {ok, HS2, MsgBuf2} = encrypt_and_hash(HS1, PayLoad),
            MsgBuf = <<MsgBuf1/binary, MsgBuf2/binary>>,
            {ok, HS2, MsgBuf};
        Err = {error, _} ->
            Err
    end.

-spec read_message(HS :: state(), Message :: binary()) ->
        {ok, state(), binary()} | {error, term()}.
read_message(HS = #noise_hs{ msgs = [{in, Msg} | Msgs] }, Message) ->
    case read_message(HS#noise_hs{ msgs = Msgs }, Msg, Message) of
        {ok, HS1, RestBuf1}  -> decrypt_and_hash(HS1, RestBuf1);
        Err = {error, _} -> Err
    end.

-spec remote_keys(HS :: state()) -> optional_keypair().
remote_keys(#noise_hs{ rs = RS }) ->
    RS.

write_message(HS, [], MsgBuf) ->
    {ok, HS, MsgBuf};
write_message(HS, [Token | Tokens], MsgBuf0) ->
    case write_token(HS, Token) of
        {ok, HS1, MsgBuf1} ->
            write_message(HS1, Tokens, <<MsgBuf0/binary, MsgBuf1/binary>>);
        Err = {error, _} ->
            Err
    end.

read_message(HS, [], Data) ->
    {ok, HS, Data};
read_message(HS, [Token | Tokens], Data0) ->
    case read_token(HS, Token, Data0) of
        {ok, HS1, Data1} -> read_message(HS1, Tokens, Data1);
        Err = {error, _} -> Err
    end.

write_token(HS = #noise_hs{ e = undefined }, e) ->
    E = new_key_pair(HS),
    PubE = herrie_keypair:pubkey(E),
    {ok, mix_hash(HS#noise_hs{ e = E }, PubE), PubE};
%% Should only apply during test - TODO: secure this
write_token(HS = #noise_hs{ e = E }, e) ->
    PubE = herrie_keypair:pubkey(E),
    {ok, mix_hash(HS, PubE), PubE};
write_token(HS = #noise_hs{ s = S }, s) ->
    {ok, HS1, Msg} = encrypt_and_hash(HS, herrie_keypair:pubkey(S)),
    {ok, HS1, Msg};
write_token(HS, Token) ->
    {K1, K2} = dh_token(HS, Token),
    case dh(HS, K1, K2) of
        {ok, Shared} ->
            {ok, mix_key(HS, Shared), <<>>};
        {error, _} ->
            {error, {bad_data, {invalid_public_key, Token}}}
    end.

read_token(HS = #noise_hs{ re = undefined, dh = DH }, e, Data0) ->
    DHLen = herrie_crypto:dhpklen(DH),
    case Data0 of
        <<REPub:DHLen/binary, Data1/binary>> ->
            RE = herrie_keypair:new(DH, REPub),
            {ok, mix_hash(HS#noise_hs{ re = RE }, REPub), Data1};
        _ ->
            {error, {bad_data, {failed_to_read_token, e, DHLen}}}
    end;
read_token(HS = #noise_hs{ rs = undefined, dh = DH }, s, Data0) ->
    DHLen = case has_key(HS) of
        true  -> herrie_crypto:dhpklen(DH) + 16;
        false -> herrie_crypto:dhpklen(DH)
    end,
    case Data0 of
        <<Temp:DHLen/binary, Data1/binary>> ->
            case decrypt_and_hash(HS, Temp) of
                {ok, HS1, RSPub} ->
                    RS = herrie_keypair:new(DH, RSPub),
                    {ok, HS1#noise_hs{ rs = RS }, Data1};
                Err = {error, _} ->
                    Err
            end;
        _ ->
            {error, {bad_data, {failed_to_read_token, s, DHLen}}}
    end;
read_token(HS, Token, Data) ->
    {K1, K2} = dh_token(HS, Token),
    case dh(HS, K1, K2) of
        {ok, Shared} ->
            {ok, mix_key(HS, Shared), Data};
        {error, _} ->
            {error, {bad_data, {invalid_public_key, Token}}}
    end.

dh_token(#noise_hs{ e = E, re = RE }                  , ee) -> {E, RE};
dh_token(#noise_hs{ e = E, rs = RS, role = initiator }, es) -> {E, RS};
dh_token(#noise_hs{ s = S, re = RE, role = responder }, es) -> {S, RE};
dh_token(#noise_hs{ s = S, re = RE, role = initiator }, se) -> {S, RE};
dh_token(#noise_hs{ e = E, rs = RS, role = responder }, se) -> {E, RS};
dh_token(#noise_hs{ s = S, rs = RS }                  , ss) -> {S, RS}.

%% Local wrappers
new_key_pair(#noise_hs{ dh = DH }) ->
    herrie_keypair:new(DH).

dh(#noise_hs{ dh = DH }, Key1, Key2) ->
    try
        {ok, herrie_crypto:dh(DH, Key1, Key2)}
    catch
        error:_ -> {error, invalid_public_key}
    end.

has_key(#noise_hs{ ss = SS }) ->
    CS = herrie_sym_state:cipher_state(SS),
    herrie_cipher_state:has_key(CS).

mix_key(HS = #noise_hs{ ss = SS0 }, Data) ->
    HS#noise_hs{ ss = herrie_sym_state:mix_key(SS0, Data) }.

mix_hash(HS = #noise_hs{ ss = SS0 }, Data) ->
    HS#noise_hs{ ss = herrie_sym_state:mix_hash(SS0, Data) }.

encrypt_and_hash(HS = #noise_hs{ ss = SS0 }, PlainText) ->
    {ok, SS1, CipherText} = herrie_sym_state:encrypt_and_hash(SS0, PlainText),
    {ok, HS#noise_hs{ ss = SS1 }, CipherText}.

decrypt_and_hash(HS = #noise_hs{ ss = SS0 }, CipherText) ->
    case herrie_sym_state:decrypt_and_hash(SS0, CipherText) of
        {ok, SS1, PlainText} ->
            {ok, HS#noise_hs{ ss = SS1 }, PlainText};

        {error, Reason} ->
            {error, Reason}
    end.

