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
cannot be fetched, its OpenID Connect discovery document (`https://host/t/tn_…/.well-known/openid-configuration`);
`RakomiDiscovery.DiscoveryUris(issuer)` returns both URLs in that order. Then it fetches the JSON Web Key Set at the
document's `jwks_uri`. It throws `RakomiDiscoveryException` unless:

- the issuer and every URL in the document are absolute HTTPS URLs, and no response redirects;
- the document's `issuer` is equal, character for character, to the issuer you passed (a document naming another
  issuer stops discovery; the next URL is not tried);
- the required members are present: `authorization_endpoint`, `token_endpoint`, `jwks_uri` and
  `response_types_supported`, and in an OpenID Connect document also `subject_types_supported` and
  `id_token_signing_alg_values_supported` (empty in the result when RFC 8414 metadata does not publish them);
- the key set has at least one key, each with a `kty` and no private key members;
- both documents are valid JSON of at most 1 MiB and arrive within the timeout (10 seconds by default).

An overload takes your own `HttpClient` and timeout:

```csharp
RakomiDiscoveryResult result = await RakomiDiscovery.DiscoverAsync(
    new Uri("https://api.rakomi.com/t/tn_…"), httpClient, TimeSpan.FromSeconds(5), cancellationToken);
```

This package does not validate tokens; the keys it returns are the input for that.

License: MIT.
