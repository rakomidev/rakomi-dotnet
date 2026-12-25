# Rakomi for .NET

.NET packages for [Rakomi](https://rakomi.com).

| Package | What it does |
|---|---|
| [`Rakomi`](src/Rakomi/README.md) | Sign-in with the authorization code flow and PKCE, token refresh, revocation and logout, access-token verification, and discovery. |
| [`Rakomi.Sdk`](src/Rakomi.Sdk/README.md) | The Rakomi SDK as one package. It brings in `Rakomi`. |

Both target .NET 8 and later.

```sh
dotnet add package Rakomi
```

```csharp
using Rakomi;

RakomiClient client = new(new RakomiClientOptions
{
    Issuer = "https://api.rakomi.com/t/tn_…",
    ClientId = clientId,
    ClientSecret = clientSecret, // leave out for a public client
});

RakomiAuthorizationRequest request = await client.BuildAuthorizationRequestAsync("https://app.example.com/callback");
// Keep request.State, request.Nonce and request.CodeVerifier in the session, redirect to request.Url.AbsoluteUri; then:
string code = await client.ValidateCallbackAsync(queryString, state);
RakomiTokenSet tokens = await client.ExchangeCodeAsync(code, codeVerifier, "https://app.example.com/callback", nonce);
```

The [package README](src/Rakomi/README.md) has the whole flow, refresh, logout, verification in an API, and the errors.

The issuer is the one of the environment whose tokens you accept, exactly as its tokens carry it in `iss`.
There is no default: `https://api.rakomi.com` on its own is the issuer of the Rakomi platform, not of your
tenant, and its keys never verify your tokens.

## Build

```sh
dotnet test
dotnet pack -c Release -o dist
```

The SDK version is pinned in `global.json`. The tests run the shared conformance vectors of the Rakomi server-side SDKs
(`conformance/v1`) against this client, together with tests of its own.

## Security

See [SECURITY.md](SECURITY.md).

## License

MIT, see [LICENSE](LICENSE).
