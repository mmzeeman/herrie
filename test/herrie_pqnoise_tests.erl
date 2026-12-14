%%%-------------------------------------------------------------------
%%% @copyright (C) 2026, herrie developers
%%%-------------------------------------------------------------------
%%
%% Hybrid PQNoise (DH + KEM) handshake tests. The protocol names,
%% pattern tables and symmetric-state transitions follow the pinned
%% Clatter 2.3.0 hybrid implementation.
%%
%%%-------------------------------------------------------------------

-module(herrie_pqnoise_tests).

-include_lib("eunit/include/eunit.hrl").

-define(PROFILE, "25519+MLKEM768_ChaChaPoly_BLAKE2s").

hybrid_patterns() ->
    [ hybridNN, hybridNK, hybridNX, hybridKN, hybridKK, hybridKX
    , hybridXN, hybridXK, hybridXX, hybridIN, hybridIK, hybridIX ].

hybrid_test_() ->
    case herrie_kem:supported() of
        [] -> [];
        _  -> [ {atom_to_list(P), fun() -> hybrid_roundtrip(P) end}
                || P <- hybrid_patterns() ]
    end.

%% Round-trip a full handshake between two herrie peers, exchange a
%% transport message in both directions and compare the handshake
%% hashes.
hybrid_roundtrip(Pattern) ->
    Name = "Noise_" ++ atom_to_list(Pattern) ++ "_" ++ ?PROFILE,
    Protocol = herrie_protocol:from_name(Name),
    KT = herrie_protocol:key_type(Protocol),
    InitS = herrie_keypair:new(KT),
    RespS = herrie_keypair:new(KT),

    {ok, I0} = herrie_hs_state:init(Protocol, initiator, <<"prologue">>,
                                    init_keys(Protocol, initiator, KT, InitS, RespS)),
    {ok, R0} = herrie_hs_state:init(Protocol, responder, <<"prologue">>,
                                    init_keys(Protocol, responder, KT, RespS, InitS)),

    {I1, R1} = drive(I0, R0, 0),

    {ok, #{ hs_hash := IHash, tx := ITx, rx := IRx }} = herrie_hs_state:finalize(I1),
    {ok, #{ hs_hash := RHash, tx := RTx, rx := RRx }} = herrie_hs_state:finalize(R1),

    ?assertNotEqual(<<>>, IHash),
    ?assertEqual(IHash, RHash),

    {ok, _, CT} = herrie_cipher_state:encrypt_with_ad(ITx, <<>>, <<"transport i2r">>),
    {ok, _, <<"transport i2r">>} = herrie_cipher_state:decrypt_with_ad(RRx, <<>>, CT),
    {ok, _, CT2} = herrie_cipher_state:encrypt_with_ad(RTx, <<>>, <<"transport r2i">>),
    {ok, _, <<"transport r2i">>} = herrie_cipher_state:decrypt_with_ad(IRx, <<>>, CT2),
    ok.

init_keys(Protocol, Role, KT, OwnS, PeerS) ->
    Pre = herrie_protocol:pre_msgs(Role, Protocol),
    RS = case lists:member({in, [s]}, Pre) of
             true  -> herrie_keypair:new(KT, herrie_keypair:pubkey(PeerS));
             false -> undefined
         end,
    {OwnS, undefined, RS, undefined}.

drive(I, R, N) ->
    case {herrie_hs_state:next_message(I), herrie_hs_state:next_message(R)} of
        {done, done} ->
            {I, R};
        {out, in} ->
            Payload = <<"payload ", (integer_to_binary(N))/binary>>,
            {ok, I1, Msg} = herrie_hs_state:write_message(I, Payload),
            {ok, R1, Payload} = herrie_hs_state:read_message(R, Msg),
            drive(I1, R1, N + 1);
        {in, out} ->
            Payload = <<"payload ", (integer_to_binary(N))/binary>>,
            {ok, R1, Msg} = herrie_hs_state:write_message(R, Payload),
            {ok, I1, Payload} = herrie_hs_state:read_message(I, Msg),
            drive(I1, R1, N + 1)
    end.

%% Message size: no hybrid handshake message may exceed the Noise
%% 65535-byte message limit.
message_size_test_() ->
    case herrie_kem:supported() of
        [] -> [];
        _  -> [ {atom_to_list(P), fun() -> message_size(P) end}
                || P <- hybrid_patterns() ]
    end.

message_size(Pattern) ->
    Name = "Noise_" ++ atom_to_list(Pattern) ++ "_" ++ ?PROFILE,
    Protocol = herrie_protocol:from_name(Name),
    KT = herrie_protocol:key_type(Protocol),
    InitS = herrie_keypair:new(KT),
    RespS = herrie_keypair:new(KT),
    {ok, I0} = herrie_hs_state:init(Protocol, initiator, <<>>,
                                    init_keys(Protocol, initiator, KT, InitS, RespS)),
    {ok, R0} = herrie_hs_state:init(Protocol, responder, <<>>,
                                    init_keys(Protocol, responder, KT, RespS, InitS)),
    MaxMsg = max_message(I0, R0, 0, 0),
    ?assert(MaxMsg =< 65535).

max_message(I, R, N, Max) ->
    case {herrie_hs_state:next_message(I), herrie_hs_state:next_message(R)} of
        {done, done} ->
            Max;
        {out, in} ->
            {ok, I1, Msg} = herrie_hs_state:write_message(I, <<>>),
            {ok, R1, <<>>} = herrie_hs_state:read_message(R, Msg),
            max_message(I1, R1, N + 1, erlang:max(Max, byte_size(Msg)));
        {in, out} ->
            {ok, R1, Msg} = herrie_hs_state:write_message(R, <<>>),
            {ok, I1, <<>>} = herrie_hs_state:read_message(I, Msg),
            max_message(I1, R1, N + 1, erlang:max(Max, byte_size(Msg)))
    end.
