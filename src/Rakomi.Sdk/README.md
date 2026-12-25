# Rakomi.Sdk

The Rakomi SDK for .NET as one package. It brings in the [`Rakomi`](https://www.nuget.org/packages/Rakomi) package: sign-in
with the authorization code flow and PKCE, token refresh, revocation and logout, access-token verification in an API, and
discovery. Its README has the details.

```sh
dotnet add package Rakomi.Sdk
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

The issuer is the one of the environment whose tokens you accept, exactly as its tokens carry it in `iss`.
There is no default: `https://api.rakomi.com` on its own is the issuer of the Rakomi platform, not of your
tenant, and its keys never verify your tokens.

License: MIT.
