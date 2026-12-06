%%% ------------------------------------------------------------------
%%% @copyright 2018, Aeternity Anstalt
%%% @copyright 2026, herrie developers
%%%
%%% @doc Module is an abstract data type for a key pair.
%%%
%%% @end
%%% ------------------------------------------------------------------

-module(herrie_keypair).

-export([ key_type/1
        , new/1
        , new/2
        , new/3
        , pubkey/1
        , seckey/1
        ]).

-type key_type() :: dh25519 | dh448 | dhbp384 | dhbp512 | dhp384 | dhp521.

-record(kp, { type :: key_type()
            , sec  :: undefined | herrie_crypto:key_fun()
            , pub  :: binary() }).

%% Abstract keypair holding a secret key/public key pair and its type.
-opaque keypair() :: #kp{}.

-export_type([keypair/0]).

%% @doc Generate a new keypair of type `Type'.
-spec new(Type :: key_type()) -> keypair().
new(Type) ->
    {Pub, Sec} = new_key_pair(Type),
    #kp{ type = Type, sec = Sec, pub = Pub }.

%% @doc Create a new keypair of type `Type'. If `Public' is `undefined'
%% it will be computed from the `Secret' (using the curve/algorithm
%% indicated by `Type').
-spec new(Type :: key_type(),
          Secret :: binary() | undefined,
          Public :: binary() | undefined) -> keypair().
new(Type, Secret, undefined) ->
    case valid_secret(Type, Secret) of
        true  -> new(Type, Secret, pubkey_from_secret(Type, Secret));
        false -> error({invalid_secret_key, Type})
    end;
new(Type, Secret, Public) ->
    case valid_secret(Type, Secret) of
        true  -> #kp{ type = Type, sec = herrie_crypto:wrap(Secret), pub = Public };
        false -> error({invalid_secret_key, Type})
    end.

%% @doc Define a "public only" keypair - holding just a public key and
%% `undefined' for secret key.
-spec new(Type :: key_type(), Public :: binary()) -> keypair().
new(Type, Public) ->
    #kp{ type = Type, sec = undefined, pub = Public }.

%% @doc Accessor function - return the key type of the key pair.
-spec key_type(KeyPair :: keypair()) -> key_type().
key_type(#kp{ type = T }) ->
    T.

%% @doc Accessor function - return the public key of the key pair.
-spec pubkey(KeyPair :: keypair()) -> binary().
pubkey(#kp{ pub = P }) ->
    P.

%% @doc Accessor function - return the secret key of the key pair.
%% This function will throw an error if the key pair is "public only".
-spec seckey(KeyPair :: keypair()) -> binary().
seckey(#kp{ sec = undefined }) ->
    error(keypair_is_public_only);
seckey(#kp{ sec = S }) ->
    S().

%% -- Local functions --------------------------------------------------------
new_key_pair(Type) when Type == dh25519; Type == dh448;
                        Type == dhbp384; Type == dhbp512;
                        Type == dhp384; Type == dhp521 ->
    {Pub, Sec} = crypto:generate_key(ecdh, herrie_crypto:ecdh_curve(Type)),
    {Pub, fun() -> Sec end};
new_key_pair(Type) ->
    error({unsupported_key_type, Type}).

pubkey_from_secret(Type, Secret) when Type == dh25519; Type == dh448;
                                      Type == dhbp384; Type == dhbp512;
                                      Type == dhp384; Type == dhp521 ->
    {Public, Secret} = crypto:generate_key(ecdh, herrie_crypto:ecdh_curve(Type), Secret),
    Public.

%% Imported secrets must have the exact private key length of the DH
%% function. For the named-curve functions the secret must also lie in
%% [1, q - 1]; OpenSSL does not reject out-of-range scalars, so the check
%% is done here. X25519 and X448 accept any byte string of the right
%% length as secret, the curve implementation clamps it.
valid_secret(Type, Secret) when Type == dhbp384; Type == dhbp512;
                                Type == dhp384; Type == dhp521 ->
    D = binary:decode_unsigned(Secret),
    byte_size(Secret) =:= herrie_crypto:dhlen(Type)
        andalso D > 0
        andalso D < order(Type);
valid_secret(Type, Secret) when Type == dh25519; Type == dh448 ->
    byte_size(Secret) =:= herrie_crypto:dhlen(Type).

order(Type) ->
    {_, _, _, OrderBin, _Cofactor} = crypto:ec_curve(herrie_crypto:ecdh_curve(Type)),
    binary:decode_unsigned(OrderBin).
