%%%-------------------------------------------------------------------
%%% @copyright (C) 2018, Aeternity Anstalt
%%%-------------------------------------------------------------------
-module(herrie_bad_data_tests).

-include_lib("eunit/include/eunit.hrl").

bad_data_hs_1_test() ->
    SrvKeyPair = herrie_keypair:new(dh25519),
    Proto      = herrie_protocol:to_name(xk, dh25519, 'ChaChaPoly', blake2b),
    Opts       = [{echos, 1}, {reply, self()}],
    Srv        = herrie_utils:echo_srv_start(4567, Proto, SrvKeyPair, Opts),

    bad_client(4567),

    SrvRes =
        receive {Srv, server_result, Res0} -> Res0
        after 500 -> timeout end,
    ?assertMatch({error, {bad_data, _}}, SrvRes),
    ok.

bad_client(Port) ->
    {ok, Sock} = gen_tcp:connect("localhost", Port, [binary, {reuseaddr, true}], 100),
    gen_tcp:send(Sock, <<0:256/unit:8>>),
    timer:sleep(100),
    gen_tcp:close(Sock).

%% An invalid remote public key must make the handshake fail with a
%% `bad_data' error instead of crashing the connection process.
bad_data_named_curves_test_() ->
    [ {atom_to_list(DH), fun() -> bad_data_named_curve(DH) end}
      || DH <- test_utils:named_curve_dhs() ].

bad_data_named_curve(DH) ->
    Name   = iolist_to_binary("Noise_XK_" ++ test_utils:curve_dh_name(DH) ++ "_ChaChaPoly_SHA512"),
    Port0  = 4610 + 10 * dh_index(DH, test_utils:named_curve_dhs(), 1),
    Server = herrie_keypair:new(DH),
    Opts   = [{echos, 1}, {reply, self()}],

    lists:foreach(
      fun({Label, ClientData}) ->
              Port = Port0 + case Label of invalid_length -> 1; compressed -> 2; off_curve -> 3 end,
              Srv = herrie_utils:echo_srv_start(Port, Name, Server, Opts),
              bad_curve_client(Port, ClientData),
              Res = receive
                        {Srv, server_result, R} -> R
                    after 500 -> timeout
                    end,
              ?assertMatch({error, {bad_data, _}}, Res)
      end,
      [ {invalid_length, <<(herrie_crypto:dhpklen(DH) - 1):16, 0:(8 * (herrie_crypto:dhpklen(DH) - 1))>>}
      , {compressed,     frame(DH, compressed_key(DH))}
      , {off_curve,      frame(DH, flip_last(herrie_keypair:pubkey(herrie_keypair:new(DH))))}
      ]),
    ok.

dh_index(DH, [DH | _], I) -> I;
dh_index(DH, [_ | Rest], I) -> dh_index(DH, Rest, I + 1).

frame(_DH, Key) ->
    Len = byte_size(Key) + 16,
    <<Len:16, Key/binary, 0:16/unit:8>>.

compressed_key(DH) ->
    Pub  = herrie_keypair:pubkey(herrie_keypair:new(DH)),
    Half = (byte_size(Pub) - 1) div 2,
    <<4:8, X:Half/binary, _/binary>> = Pub,
    <<2:8, X:Half/binary, 0:Half/unit:8>>.

flip_last(Bin) ->
    N = byte_size(Bin) - 1,
    <<Front:N/binary, Last:8>> = Bin,
    <<Front:N/binary, (Last bxor 16#FF):8>>.

bad_curve_client(Port, Data) ->
    {ok, Sock} = gen_tcp:connect("localhost", Port, [binary, {reuseaddr, true}], 100),
    gen_tcp:send(Sock, Data),
    timer:sleep(100),
    gen_tcp:close(Sock).

