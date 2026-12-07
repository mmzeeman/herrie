%%%-------------------------------------------------------------------
%%% @copyright (C) 2018, Aeternity Anstalt
%%%-------------------------------------------------------------------

-module(herrie_keypair_tests).

-include_lib("eunit/include/eunit.hrl").

secret_range_test_() ->
    [ {atom_to_list(DH), fun() -> secret_range(DH) end}
      || DH <- test_utils:named_curve_dhs() ].

%% An imported secret must have the exact private key length of the curve
%% and lie in [1, q - 1]. OpenSSL does not reject out-of-range scalars, so
%% herrie has to do it.
secret_range(DH) ->
    Len = herrie_crypto:dhlen(DH),
    Q   = curve_order(DH),

    ?assertError({invalid_secret_key, DH},
                 herrie_keypair:new(DH, <<0:Len/unit:8>>, undefined)),
    ?assertError({invalid_secret_key, DH},
                 herrie_keypair:new(DH, fixed_width(binary:encode_unsigned(Q), Len), undefined)),
    ?assertError({invalid_secret_key, DH},
                 herrie_keypair:new(DH, fixed_width(binary:encode_unsigned(Q + 1), Len), undefined)),
    ?assertError({invalid_secret_key, DH},
                 herrie_keypair:new(DH, <<1, 2, 3>>, undefined)),

    Qm1 = fixed_width(binary:encode_unsigned(Q - 1), Len),
    KP  = herrie_keypair:new(DH, Qm1, undefined),
    ?assertEqual(herrie_crypto:dhpklen(DH), byte_size(herrie_keypair:pubkey(KP))),

    {Pub, Sec} = crypto:generate_key(ecdh, herrie_crypto:ecdh_curve(DH)),
    Imported   = herrie_keypair:new(DH, Sec, undefined),
    ?assertEqual(Pub, herrie_keypair:pubkey(Imported)),

    ok.

%% The exact private key length is required for every DH function.
secret_length_test_() ->
    [ ?_test(begin
                 Len = herrie_crypto:dhlen(DH),
                 Sec = <<0:Len/unit:8, 16#AA:8>>,
                 ?assertError({invalid_secret_key, DH},
                              herrie_keypair:new(DH, Sec, undefined)),
                 {Pub, Valid} = crypto:generate_key(ecdh, herrie_crypto:ecdh_curve(DH)),
                 ?assertEqual(Pub, herrie_keypair:pubkey(herrie_keypair:new(DH, Valid, undefined)))
             end)
        || DH <- [dh25519, dh448 | test_utils:named_curve_dhs()] ].

curve_order(DH) ->
    {_, _, _, OrderBin, _Cofactor} = crypto:ec_curve(herrie_crypto:ecdh_curve(DH)),
    binary:decode_unsigned(OrderBin).

fixed_width(Bin, Len) when byte_size(Bin) < Len ->
    Pad = Len - byte_size(Bin),
    <<0:Pad/unit:8, Bin/binary>>;
fixed_width(Bin, _) ->
    Bin.
