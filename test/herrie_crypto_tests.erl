%%%-------------------------------------------------------------------
%%% @copyright (C) 2018, Aeternity Anstalt
%%%-------------------------------------------------------------------

-module(herrie_crypto_tests).

-include_lib("eunit/include/eunit.hrl").

curve25519_test() ->
    KeyPair1 = herrie_keypair:new(dh25519),
    KeyPair2 = herrie_keypair:new(dh25519),

    SharedA = herrie_crypto:dh(dh25519, KeyPair1, KeyPair2),
    SharedB = herrie_crypto:dh(dh25519, KeyPair2, KeyPair1),
    ?assertMatch(SharedA, SharedB),

    #{ a_pub := APub, a_priv := APriv,
       b_pub := BPub, b_priv := BPriv, shared := Shared } = test_utils:curve25519_data(),

    KeyPair3 = herrie_keypair:new(dh25519, APriv, APub),
    KeyPair4 = herrie_keypair:new(dh25519, BPriv, BPub),
    ?assertMatch(Shared, herrie_crypto:dh(dh25519, KeyPair3, KeyPair4)),
    ?assertMatch(Shared, herrie_crypto:dh(dh25519, KeyPair4, KeyPair3)),

    ok.

chachapoly_test() ->
    #{ key := Key, nonce := Nonce, ad := AD, mac := MAC,
       pt := PlainText, ct := CipherText } = test_utils:chacha_data(),
    PTLen  = byte_size(PlainText),
    CTLen  = byte_size(CipherText),
    MACLen = byte_size(MAC),

    %% Sanity check
    ?assert(PTLen == CTLen),

    <<CipherText0:CTLen/binary, MAC0:MACLen/binary>> =
        herrie_crypto:encrypt('ChaChaPoly', Key, Nonce, AD, PlainText),

    ?assertMatch(CipherText, CipherText0),
    ?assertMatch(MAC, MAC0),

    <<PlainText0:PTLen/binary>> =
        herrie_crypto:decrypt('ChaChaPoly', Key, Nonce, AD, <<CipherText/binary, MAC/binary>>),

    ?assertMatch(PlainText, PlainText0),

    Key1 = herrie_crypto:rekey('ChaChaPoly', Key),
    <<CipherText1:CTLen/binary, MAC1:MACLen/binary>> =
        herrie_crypto:encrypt('ChaChaPoly', Key1, Nonce, AD, PlainText),
    <<PlainText1:PTLen/binary>> =
        herrie_crypto:decrypt('ChaChaPoly', Key1, Nonce, AD, <<CipherText1/binary, MAC1/binary>>),
    ?assertMatch(PlainText, PlainText1),
    ok.

aesgcm_test() ->
    #{ key := Key, nonce := Nonce, ad := AD, mac := MAC,
       pt := PlainText, ct := CipherText } = test_utils:aesgcm_data(),
    PTLen  = byte_size(PlainText),
    CTLen  = byte_size(CipherText),
    MACLen = byte_size(MAC),

    %% Sanity check
    ?assert(PTLen == CTLen),

    <<CipherText0:CTLen/binary, MAC0:MACLen/binary>> =
        herrie_crypto:encrypt('AESGCM', Key, Nonce, AD, PlainText),

    ?assertMatch(CipherText, CipherText0),
    ?assertMatch(MAC, MAC0),

    <<PlainText0:PTLen/binary>> =
        herrie_crypto:decrypt('AESGCM', Key, Nonce, AD, <<CipherText/binary, MAC/binary>>),

    ?assertMatch(PlainText, PlainText0),

    Key1 = herrie_crypto:rekey('AESGCM', Key),
    <<CipherText1:CTLen/binary, MAC1:MACLen/binary>> =
        herrie_crypto:encrypt('AESGCM', Key1, Nonce, AD, PlainText),
    <<PlainText1:PTLen/binary>> =
        herrie_crypto:decrypt('AESGCM', Key1, Nonce, AD, <<CipherText1/binary, MAC1/binary>>),
    ?assertMatch(PlainText, PlainText1),
    ok.


blake2b_test() ->
    Test = fun(#{ input := In, output := Out }) ->
               ?assertMatch(Out, herrie_crypto:hash(blake2b, In)),
               ?assertMatch(Out, herrie_crypto:hash(blake2b, binary_to_list(In)))
           end,
    lists:foreach(Test, test_utils:blake2b_data()).

blake2s_test() ->
     #{ input := In, output := Out } = test_utils:blake2s_data(),
     ?assertMatch(Out, herrie_crypto:hash(blake2s, In)),
     ?assertMatch(Out, herrie_crypto:hash(blake2s, binary_to_list(In))).

blake2b_hmac_test() ->
    Test = fun(#{ key := Key, data := Data, hmac := HMAC }) ->
               ?assertMatch(HMAC, herrie_crypto:hmac(blake2b, Key, Data)),
               ?assertMatch(HMAC, herrie_crypto:hmac(blake2b, Key, binary_to_list(Data)))
           end,
    lists:foreach(Test, test_utils:blake2b_hmac_data()).

blake2b_hkdf_test() ->
    Test = fun(#{ key := Key, data := Data, out1 := Out1, out2 := Out2 }) ->
               ?assertMatch([Out1, Out2, _], herrie_crypto:hkdf(blake2b, Key, Data)),
               ?assertMatch([Out1, Out2, _], herrie_crypto:hkdf(blake2b, Key, binary_to_list(Data)))
           end,
    lists:foreach(Test, test_utils:blake2b_hkdf_data()).

dh_lengths_test_() ->
    [ ?_test(begin
                 KP1 = herrie_keypair:new(DH),
                 KP2 = herrie_keypair:new(DH),
                 ?assertEqual(herrie_crypto:dhpklen(DH), byte_size(herrie_keypair:pubkey(KP1))),
                 ?assertEqual(herrie_crypto:dhlen(DH), byte_size(herrie_crypto:dh(DH, KP1, KP2)))
             end)
      || DH <- [dh25519, dh448] ].

named_curve_dh_test_() ->
    [ {atom_to_list(DH), fun() -> named_curve_dh(DH) end}
      || DH <- test_utils:named_curve_dhs() ].

named_curve_dh(DH) ->
    KeyPair1 = herrie_keypair:new(DH),
    KeyPair2 = herrie_keypair:new(DH),

    SharedA = herrie_crypto:dh(DH, KeyPair1, KeyPair2),
    SharedB = herrie_crypto:dh(DH, KeyPair2, KeyPair1),
    ?assertMatch(SharedA, SharedB),

    #{ a_pub := APub, a_priv := APriv,
       b_pub := BPub, b_priv := BPriv, shared := Shared } = test_utils:curve_dh_data(DH),

    KeyPair3 = herrie_keypair:new(DH, APriv, APub),
    KeyPair4 = herrie_keypair:new(DH, BPriv, BPub),
    ?assertMatch(Shared, herrie_crypto:dh(DH, KeyPair3, KeyPair4)),
    ?assertMatch(Shared, herrie_crypto:dh(DH, KeyPair4, KeyPair3)),

    ok.

%% Over 1000 generated pairs, the public key length equals `dhpklen' and
%% starts with 0x04, the private key length matches the naming table, and
%% the shared secret length equals `dhlen'.
named_curve_dh_lengths_test_() ->
    [ {atom_to_list(DH), fun() -> named_curve_dh_lengths(DH) end}
      || DH <- test_utils:named_curve_dhs() ].

named_curve_dh_lengths(DH) ->
    PkLen = herrie_crypto:dhpklen(DH),
    ShLen = herrie_crypto:dhlen(DH),
    lists:foreach(
      fun(_) ->
              KP1 = herrie_keypair:new(DH),
              KP2 = herrie_keypair:new(DH),
              Pub = herrie_keypair:pubkey(KP1),
              ?assertEqual(PkLen, byte_size(Pub)),
              ?assertMatch(<<4:8, _/binary>>, Pub),
              ?assertEqual(ShLen, byte_size(herrie_keypair:seckey(KP1))),
              ?assertEqual(ShLen, byte_size(herrie_crypto:dh(DH, KP1, KP2)))
      end, lists:seq(1, 1000)),
    ok.

