# Rakomi

Authorization server metadata discovery (RFC 8414, OpenID Connect) for [Rakomi](https://rakomi.com) issuers, for
.NET 8 and later.

```sh
dotnet add package Rakomi
```

```csharp
using Rakomi;

RakomiDiscoveryResult result = await RakomiDiscovery.DiscoverAsync(new Uri("https://api.rakomi.com/t/tn_…"));

Console.WriteLine(result.Metadata.TokenEndpoint);
foreach (RakomiJsonWebKey key in result.Keys.Keys)
{
    Console.WriteLine($"{key.KeyId} {key.KeyType} {key.Algorithm}");
}
```

The issuer is the one of the environment whose tokens you accept, exactly as its tokens carry it in `iss`.
There is no default: `https://api.rakomi.com` on its own is the issuer of the Rakomi platform, not of your
tenant, and its keys never verify your tokens.

`DiscoverAsync` reads the issuer's OAuth 2.0 Authorization Server Metadata (RFC 8414,
`https://host/.well-known/oauth-authorization-server/t/tn_…` for the issuer `https://host/t/tn_…`) and, when that
cannot be fetched or read, its OpenID Connect discovery document
(`https://host/t/tn_…/.well-known/openid-configuration`); `RakomiDiscovery.DiscoveryUris(issuer)` returns both URLs in
that order. Then it fetches the JSON Web Key Set at the document's `jwks_uri`.

A document that cannot be fetched or read moves on to the next URL: the request fails, the answer is not HTTP 200
(a redirect included), the body is larger than 1 MiB, or it is not a JSON object. A document that is a JSON object is
checked, and a failed check stops discovery; the next URL is not tried. `DiscoverAsync` throws
`RakomiDiscoveryException` unless:

- the issuer is an absolute HTTPS URL without user information, query or fragment;
- the document's `issuer` is equal, character for character, to the issuer you passed (`https://host/t/x` and
  `https://host/t/x/` are different issuers); this is checked first;
- the required members are present and not empty: `issuer`, `authorization_endpoint`, `token_endpoint`, `jwks_uri` and
  `response_types_supported`, and in an OpenID Connect document also `subject_types_supported` and
  `id_token_signing_alg_values_supported` (empty in the result when RFC 8414 metadata does not publish them);
- `jwks_uri` and every member whose name ends in `_endpoint` is an absolute HTTPS URL without user information, and the
  `*_supported` lists the package reads (`response_types_supported`, `subject_types_supported`,
  `id_token_signing_alg_values_supported`, `scopes_supported`, `grant_types_supported`, `response_modes_supported`,
  `token_endpoint_auth_methods_supported`, `code_challenge_methods_supported`, `claims_supported`) are arrays of
  strings;
- no response redirects: a redirect response is not followed, and a response that your `HttpClient` obtained by
  following a redirect is refused;
- the key set has at least one key, each with a `kty` and no private key members;
- every response arrives within one timeout for the whole call (10 seconds by default).

Plain HTTP is accepted only for local development: for an issuer on `localhost`, `127.0.0.1` or `[::1]` (written
exactly so), and then only for URLs on one of those hosts.

An overload takes your own `HttpClient` and timeout. Give it a client that does not follow redirects: discovery refuses
the answer of a followed redirect, but such a client has already sent the request to the redirect target.

```csharp
RakomiDiscoveryResult result = await RakomiDiscovery.DiscoverAsync(
    new Uri("https://api.rakomi.com/t/tn_…"), httpClient, TimeSpan.FromSeconds(5), cancellationToken);
```

This package does not validate tokens; the keys it returns are the input for that.

License: MIT.
