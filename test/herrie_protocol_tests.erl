%%%-------------------------------------------------------------------
%%% @copyright (C) 2018, Aeternity Anstalt
%%%-------------------------------------------------------------------

-module(herrie_protocol_tests).

-include_lib("eunit/include/eunit.hrl").

name_test() ->
    roundtrip("Noise_XK_25519_ChaChaPoly_SHA512"),
    roundtrip("Noise_NN_25519_AESGCM_BLAKE2b").

name_named_curves_test_() ->
    [ {atom_to_list(DH), fun() -> roundtrip(named_curve_name(DH)) end}
      || DH <- test_utils:named_curve_dhs() ].

name_unknown_dh_test() ->
    Name = "Noise_XX_BP513_ChaChaPoly_SHA512",
    ?assertError({unsupported_protocol, Name}, herrie_protocol:from_name(Name)).

%% Parsing random bad names must not create new atoms.
name_atom_count_test() ->
    Before = erlang:system_info(atom_count),
    lists:foreach(
      fun(_) ->
              Name = "Noise_XX_BAD" ++ integer_to_list(rand:uniform(16#FFFFFFFF)) ++
                     "_ChaChaPoly_SHA512",
              catch herrie_protocol:from_name(Name)
      end, lists:seq(1, 1000)),
    ?assertEqual(Before, erlang:system_info(atom_count)).

named_curve_name(DH) ->
    "Noise_XX_" ++ test_utils:curve_dh_name(DH) ++ "_ChaChaPoly_SHA512".

name2_test() ->
    Name = "Noise_NXpsk2_25519_AESGCM_SHA512",
    ?assertError({unsupported_protocol, Name}, herrie_protocol:from_name(Name)).

name_pattern_test() ->
    Pat = "XKfallback+psk0",
    ExpectedProtocol = xk_fallback_psk0, % define here, so the atom exists.
    Protocol = herrie_protocol:from_name_pattern(Pat),
    ?assertEqual(ExpectedProtocol, Protocol),
    RoundPat = herrie_protocol:to_name_pattern(Protocol),
    ?assertEqual(Pat, RoundPat).

roundtrip(Name) ->
    ExpectedName = iolist_to_binary(Name),
    ?assertMatch(ExpectedName, herrie_protocol:to_name(herrie_protocol:from_name(Name))).
