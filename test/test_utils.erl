%%%-------------------------------------------------------------------
%%% @copyright (C) 2018, Aeternity Anstalt
%%%-------------------------------------------------------------------

-module(test_utils).
-include_lib("eunit/include/eunit.hrl").

-compile([export_all, nowarn_export_all]).

%% -- Test data --------------------------------------------------------------
curve25519_data() ->
    #{ a_priv => hex_str_to_bin("0x77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"),
       a_pub  => hex_str_to_bin("0x8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"),
       b_priv => hex_str_to_bin("0x5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"),
       b_pub  => hex_str_to_bin("0xde9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"),
       shared => hex_str_to_bin("0x4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
     }.

%% The DH functions not defined by the Noise specification. Each entry is
%% only returned if the underlying curve is available in the linked OpenSSL.
named_curve_dhs() ->
    Available = crypto:supports(curves),
    [ DH || {DH, Curve} <- named_curve_dh_pairs(), lists:member(Curve, Available) ].

named_curve_dh_pairs() ->
    [ {dhbp384, brainpoolP384r1}
    , {dhbp512, brainpoolP512r1}
    , {dhp384,  secp384r1}
    , {dhp521,  secp521r1}
    ].

curve_dh_name(dhbp384) -> "BP384";
curve_dh_name(dhbp512) -> "BP512";
curve_dh_name(dhp384)  -> "P384";
curve_dh_name(dhp521)  -> "P521".

%% Fixed (private key, public key, peer key, shared secret) vectors for the
%% named-curve DH functions, produced with Python's `cryptography' package
%% and cross-checked with `openssl pkeyutl -derive'. The shared secret is
%% the X coordinate of the shared point, fixed width, big-endian.
curve_dh_data(dhbp384) ->
    #{ a_priv => hex_str_to_bin("0x0e6e497b48fdb814aad9627f246e6d957c5f17c282b5eec7da156674db03d9e"
                                 "ca4750c92fc5d35230fdea106b88527f6"),
       a_pub  => hex_str_to_bin("0x04759a1b8a4aa82ed8c31a1b65a702203c779be955f8a3c5047c938bbdeff4ac"
                                 "e1bbdf918806bda3c5dc2b8bd4b88b98a122f1a68109d271f8d5b063c78963884"
                                 "5ed6d8c89b8b8372cb69e1eb0decbc646e404993ccacca03c0629c1d34135e908"),
       b_priv => hex_str_to_bin("0x0bd58daa785da16e0e35d7cb7853b4367f3a998a084e4a568e15a8d9b6bef3b7"
                                 "8c740786ca8d97941fcda1c4ec2faf7e"),
       b_pub  => hex_str_to_bin("0x0442845baf20f1b9d0d6e6c5b28eed34433bdcd6732f31916c7d3d8add2ec9b87"
                                 "c11e9476d4dee505d2c989db060865a05784abbe8a711af6a83f08b37ffd1efcc8"
                                 "08a523fa6aa8684e1e8b3f62a3ee6543df385fe02a754637ee89ba801f0c36c"),
       shared => hex_str_to_bin("0x89a931ea05683866e5e6a5b5d4ce7f7e3a0a632266bd3d59f405160ca4725e03"
                                 "b0ad11aa0c8bd3333b010dc4386073c7")
     };
curve_dh_data(dhbp512) ->
    #{ a_priv => hex_str_to_bin("0x906ff82eb7af07586b6aff907d1cd97949b7c7d8cb8e6f04f67fcbcb27254952"
                                 "c7095453b39713dcf292ea374205fdf68ecdd49490fed5f6ace70c3a32a1713f"),
       a_pub  => hex_str_to_bin("0x04928537b6dfe2226728862c7ab872f3e6b12bfbe885fba349db1f9b447bed31"
                                 "25a49c2c127b02bbf2d0b28572c0bdde883ade7b795fe8eb958c0bbd7ea86c5766"
                                 "90f121956f2a8e501267d5ba18efb7fdd45f0b144ae238259093bce6bcab01cfc8"
                                 "ef0415646d1d34490ebe082b54263be6583f1ceb707b24e76bebf4c030869d"),
       b_priv => hex_str_to_bin("0x61e1669b9b341e256884696e7f6e919ffb9fd4077e875363954623793e4a76e9"
                                 "112dca68b5ec9dd9353425f4bbf81597e61013c430bd6dfecc27f1f716b53b92"),
       b_pub  => hex_str_to_bin("0x04241634ee409690c9728d4cab94f9edf7adcfbd4ce591e4af03bb6590f801aa"
                                 "a90c3f1ac2692a6405a22451eece4d074718a1e9a243c089b67913cdeb6be31faf"
                                 "0ce44bebcb7e01320176606a0db4b1bafe0aab89b814ee8fa6811e377c5b967fb7"
                                 "21f74cc50fc6fc8c5d37cfc8f900aff5dd6d4a20431808f24336904d7ed9b5"),
       shared => hex_str_to_bin("0x00d61475da1a4e568523c4f3905156f3f1c678195fc854eb974f129dba44f847"
                                 "b0d0546b024a95c36f767290f5aa374b66f380e9fe21b41d8b9a4df035901604")
     };
curve_dh_data(dhp384) ->
    #{ a_priv => hex_str_to_bin("0x0de2b4cae63a7a4b29b1a43f5e952d028080c1e501276fd99b3c2532d6186e1c"
                                 "461318102423bab1d3f7ee0a07237282"),
       a_pub  => hex_str_to_bin("0x04d7141941055e1921b2ce535d1ffe7931d48379ba2482c5c826e8936e393e65b"
                                 "bbff8cc763c44d23f69b8bec06ce5c9b5d926e028d9efb6255e3c7f280494e5f94"
                                 "62ffe4a46107c10fb86d64171dd36e71c37053fb4fc40e35346792462d872b7"),
       b_priv => hex_str_to_bin("0xcd4b188cd42eb26b5c866db6e9346be12159155930e05a682bfbd2aa1ba9834d"
                                 "0e8ff9d881ad2dddf2503044f585c4d1"),
       b_pub  => hex_str_to_bin("0x0439a0b691d252732fe113eb767dd8d52b0b3955e7f408b3d194fffccabd38ad8"
                                 "1f6ebca8e7b92595197b9aaa97ea0295a05de9523ea5e89c079f5b68009e2f759b"
                                 "0b53b3140db6118ce243dbe24a378a81fd6dd4864b6359777f0b44419c37014"),
       shared => hex_str_to_bin("0x4dc6b9651286bd800dbc8cf896fd587d42f0df474feb922f5158eb078b791dc0d"
                                 "581e1695a4274439cfab1705eb5030a")
     };
curve_dh_data(dhp521) ->
    #{ a_priv => hex_str_to_bin("0x0057ab0c4443f03e29d74febe96f9b768c1fc364744f253275343201f9a7e791"
                                 "c0f37ad48dc5f256467f651a689062d703fbd711ee1b5d12f5a6641b744483be253f"),
       a_pub  => hex_str_to_bin("0x0400a8d51774e62196218bd46655c092fb5eb1b77d1e7f44431fe0342dffaf384"
                                 "206af341822297484169364f5be238db314ed5e1e7ca2604e7df4fb784cbc4041b"
                                 "16900f24da26510d139e2531101adc456deaf3ceacd0e3ca3eebea3812113a6f4a"
                                 "92759b8b96ecaeef9adcb7e92ee4693069a509c10b2d4889c0b37a2959a53f99ff7d9"),
       b_priv => hex_str_to_bin("0x0063695f44dacae7373a6069ff46281306821f3efddde4b10464d414e3c77a134"
                                 "25cf40178a610e15a8f6ec35f44e24e72ca2cf19a9ef88742be43f0e64ce92c7252"),
       b_pub  => hex_str_to_bin("0x0401309746b5e1044c3805d24eeb8ef5b64391defa8e8233f3af4713edf6a5f81"
                                 "59128b5101695c532fa13a423c7dacb6ff35e2e7ecfdc875a1a9d86eb3249e8b20"
                                 "cf50079f01153c3c9ecc76ad7485b75cf747816e759df227153c70bb7074a88bea"
                                 "52abccca904eaf975f7e36b2206476702a1552a0b52de84a85b9e4b2aaa95739ec547"),
       shared => hex_str_to_bin("0x01a869bc066462fabef7a178b08efcbe0730b948528416a36c87733e30ad8b371"
                                 "eb58bf125644dfdae2ca684ed6a44ebe2e463a5b61885d3fd22f3f22e1e04134937")
     }.

chacha_data() ->
    #{ key   => hex_str_to_bin("0x1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0")
     , nonce => 16#0807060504030201
     , ad    => hex_str_to_bin("0xf33388860000000000004e91")
     , pt    => hex_str_to_bin("0x496e7465726e65742d4472616674732061726520647261667420646f63756d65"
           "6e74732076616c696420666f722061206d6178696d756d206f6620736978206d"
           "6f6e74687320616e64206d617920626520757064617465642c207265706c6163"
           "65642c206f72206f62736f6c65746564206279206f7468657220646f63756d65"
           "6e747320617420616e792074696d652e20497420697320696e617070726f7072"
           "6961746520746f2075736520496e7465726e65742d4472616674732061732072"
           "65666572656e6365206d6174657269616c206f7220746f206369746520746865"
           "6d206f74686572207468616e206173202fe2809c776f726b20696e2070726f67"
           "726573732e2fe2809d")
     , ct    => hex_str_to_bin("0x64a0861575861af460f062c79be643bd5e805cfd345cf389f108670ac76c8cb2"
           "4c6cfc18755d43eea09ee94e382d26b0bdb7b73c321b0100d4f03b7f355894cf"
           "332f830e710b97ce98c8a84abd0b948114ad176e008d33bd60f982b1ff37c855"
           "9797a06ef4f0ef61c186324e2b3506383606907b6a7c02b0f9f6157b53c867e4"
           "b9166c767b804d46a59b5216cde7a4e99040c5a40433225ee282a1b0a06c523e"
           "af4534d7f83fa1155b0047718cbc546a0d072b04b3564eea1b422273f548271a"
           "0bb2316053fa76991955ebd63159434ecebb4e466dae5a1073a6727627097a10"
           "49e617d91d361094fa68f0ff77987130305beaba2eda04df997b714d6c6f2c29"
           "a6ad5cb4022b02709b")
     , mac   => hex_str_to_bin("0xeead9d67890cbb22392336fea1851f38") }.

aesgcm_data() ->
    #{ key   => hex_str_to_bin("0x1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0")
     , nonce => 16#0807060504030201
     , ad    => hex_str_to_bin("0xf33388860000000000004e91")
     , pt    => hex_str_to_bin("0x496e7465726e65742d4472616674732061726520647261667420646f63756d65"
           "6e74732076616c696420666f722061206d6178696d756d206f6620736978206d"
           "6f6e74687320616e64206d617920626520757064617465642c207265706c6163"
           "65642c206f72206f62736f6c65746564206279206f7468657220646f63756d65"
           "6e747320617420616e792074696d652e20497420697320696e617070726f7072"
           "6961746520746f2075736520496e7465726e65742d4472616674732061732072"
           "65666572656e6365206d6174657269616c206f7220746f206369746520746865"
           "6d206f74686572207468616e206173202fe2809c776f726b20696e2070726f67"
           "726573732e2fe2809d")
     , ct    => hex_str_to_bin("0x98ecfce0ecba59276a9ea02cd557c17f54c9288139a23562fb2cbc42b6b48ac5d"
           "8e0c8f0375f44605e5fcb426935dadcea15a418d6714fe9048b6c821aae989fe"
           "c0b6ae754be63b2076a44e19c3425100e1e72451446b2f5f08227c09f89761d3"
           "36e73e798d5115bdfb6d1daefa2689ac5decb603cb7b8a569fa2d88027334d6a"
           "2c481c07a683ce2f94bdfa4285ac4ae94c4ab2b0a3c8750ca9d7932d6097735b"
           "910f74a4dfc5d2b4213c65940c7122382b00f68e587778b1651326a226864836"
           "47d41bd2c2f496503a5dac9ef20f4e8121c1a6aee4aaa53d31feb17446f3fbf3"
           "631aaebe8d5a93f1d12b397659fd0b89334374a6e1c3612963c389eff537e489"
           "c9e409ca0eed989f9")
     , mac   => hex_str_to_bin("0xa3e0121d14c9242baf812d2189ae4d6d") }.

blake2b_data() ->
    [#{ input => <<>>,
        output => hex_str_to_bin("0x786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419"
                                   "d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce")
      },
     #{ input => <<"abc">>,
        output => hex_str_to_bin("0xba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1"
                                   "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923")
      },
     #{ input => <<"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq">>,
        output => hex_str_to_bin("0x7285ff3e8bd768d69be62b3bf18765a325917fa9744ac2f582a20850bc2b1141"
                                   "ed1b3e4528595acc90772bdf2d37dc8a47130b44f33a02e8730e5ad8e166e888")
      },
     #{ input => <<"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn"
                   "hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu">>,
        output => hex_str_to_bin("0xce741ac5930fe346811175c5227bb7bfcd47f42612fae46c0809514f9e0e3a11"
                                   "ee1773287147cdeaeedff50709aa716341fe65240f4ad6777d6bfaf9726e5e52")
      }].

blake2s_data() ->
    #{ input => <<"abc">>,
       output => hex_str_to_bin("0x508C5E8C327C14E2E1A72BA34EEB452F37458B209ED63A294D999B4C86675982")
     }.

blake2b_hmac_data() ->
    [#{ key  => hex_str_to_bin("0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                                 "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        data => hex_str_to_bin("0x6666666666666666666666666666666666666666666666666666666666666666"
                                 "6666666666666666666666666666666666666666666666666666666666666666"
                                 "6666666666666666666666666666666666666666666666666666666666666666"
                                 "6666666666666666666666666666666666666666666666666666666666666666"),
        hmac => hex_str_to_bin("0x4054489AA4225A07BD7F4C89330AA6412B612AADC8FA86AFBC8EC6AC2D0F3AC8"
                                 "ECDB6601B060F47488D4074C562F848B9F6168BA8CDEE22E399057B5D53129C9")
      },
     #{ key  => hex_str_to_bin("0x4054489AA4225A07BD7F4C89330AA6412B612AADC8FA86AFBC8EC6AC2D0F3AC8"
                                 "ECDB6601B060F47488D4074C562F848B9F6168BA8CDEE22E399057B5D53129C9"),
        data => hex_str_to_bin("0x01"),
        hmac => hex_str_to_bin("0x359D3AA619DF4F73E4E8EA31D05F5631C96F119D46F6BB44B5C7772B862747E7"
                                 "818D4BC8907C1EBA90B06AD7925EC5E751E4E92D0E0233F893CD3FED8DD6FB76")
      },
     #{ key  => hex_str_to_bin("0x4054489AA4225A07BD7F4C89330AA6412B612AADC8FA86AFBC8EC6AC2D0F3AC8"
                                 "ECDB6601B060F47488D4074C562F848B9F6168BA8CDEE22E399057B5D53129C9"),
        data => hex_str_to_bin("0x359D3AA619DF4F73E4E8EA31D05F5631C96F119D46F6BB44B5C7772B862747E7"
                                 "818D4BC8907C1EBA90B06AD7925EC5E751E4E92D0E0233F893CD3FED8DD6FB7602"),
        hmac => hex_str_to_bin("0x37E23F26F8445E3B5A88949B98606131774BA4D15F2C6E17A0A43972BB4EB6B5"
                                 "CBB42F57D8B1B63B4C9EA64B0493E82A6F6D3A7037C33212EF6E4F56E321D4D9")
      }].

blake2b_hkdf_data() ->
    [#{ key  => hex_str_to_bin("0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                                 "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        data => hex_str_to_bin("0x6666666666666666666666666666666666666666666666666666666666666666"
                                 "6666666666666666666666666666666666666666666666666666666666666666"
                                 "6666666666666666666666666666666666666666666666666666666666666666"
                                 "6666666666666666666666666666666666666666666666666666666666666666"),
        out1 => hex_str_to_bin("0x359D3AA619DF4F73E4E8EA31D05F5631C96F119D46F6BB44B5C7772B862747E7"
                                 "818D4BC8907C1EBA90B06AD7925EC5E751E4E92D0E0233F893CD3FED8DD6FB76"),
        out2 => hex_str_to_bin("0x37E23F26F8445E3B5A88949B98606131774BA4D15F2C6E17A0A43972BB4EB6B5"
                                 "CBB42F57D8B1B63B4C9EA64B0493E82A6F6D3A7037C33212EF6E4F56E321D4D9")
      }].

noise_test_vectors() ->
    parse_test_vectors("test/test_vectors.txt").

hex_str_to_bin("0x" ++ Rest) -> << <<(list_to_integer([C], 16)):4>> || C <- Rest >>.

parse_test_vectors(File) ->
    {ok, Bin} = file:read_file(File),
    #{ <<"vectors">> := Vectors } = json:decode(Bin),
    binary_keys_to_atoms(Vectors).

%% Helper to convert binary keys to atoms (OTP 27's json module returns binary keys)
binary_keys_to_atoms(List) when is_list(List) ->
    [binary_keys_to_atoms(E) || E <- List];
binary_keys_to_atoms(Map) when is_map(Map) ->
    #{key_to_atom(K) => binary_keys_to_atoms(V) || K := V <- Map};
binary_keys_to_atoms(Other) ->
    Other.

key_to_atom(B) when is_binary(B) ->
    binary_to_atom(B, utf8);
key_to_atom(K) ->
    K.

%% Only test supported configurations
noise_test_filter(Tests0) ->
    Tests1 = [ T || T = #{ protocol_name := Name } <- Tests0, supported(Name) ],
    Unsupported = Tests0 -- Tests1,
    case Unsupported of
        [] -> ok;
        _  ->
            ?debugFmt("NOTICE: ~p test vectors out of ~p are unsupported",
                      [length(Unsupported), length(Tests0)]),
            analyse_unsupported([Name || #{ protocol_name := Name } <- Unsupported])
    end,
    Tests1.

supported(Name) ->
    try 
        herrie_protocol:from_name(Name),
        true
    catch
        error:{unsupported_protocol, _} ->
            false
    end.

analyse_unsupported(Us) ->
    UParts = lists:map(fun dismount_protocol/1, Us),
    UPats  = lists:usort([ Pat  || {Pat, _, _, _}  <- UParts, not herrie_protocol:supported_pattern(Pat) ]),
    ?debugFmt("\nUnsupported patterns: ~120p", [UPats]).

dismount_protocol(P) ->
        case string:lexemes(binary_to_list(P), "_") of
            ["Noise", PatStr, DhStr, CiphStr, HashStr] ->
                try
                    {herrie_protocol:from_name_pattern(PatStr),
                     herrie_protocol:from_name_dh(DhStr),
                     herrie_protocol:from_name_cipher(CiphStr),
                     herrie_protocol:from_name_hash(HashStr)}
                catch
                    error:badarg ->
                        {PatStr, undefined, undefined, undefined}
                end
        end.
