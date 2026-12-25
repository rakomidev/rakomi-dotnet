# Rakomi

.NET client for [Rakomi](https://rakomi.com), EU-native authentication as a service: sign users in with the
authorization code flow and PKCE, exchange and refresh tokens, revoke them, build the logout URL, and verify access
tokens in your API. For .NET 8 and later, with no dependencies.

```sh
dotnet add package Rakomi
```

## Configure a client

```csharp
using Rakomi;

RakomiClient client = new(new RakomiClientOptions
{
    Issuer = issuer,             // e.g. https://api.rakomi.com/t/tn_…
    ClientId = clientId,
    ClientSecret = clientSecret, // leave out for a public client
});
```

| Option | Default | |
|---|---|---|
| `Issuer` | none, required | The exact `iss` of the environment whose users sign in or whose tokens you accept. An `https` URL without user information, query or fragment; plain `http` only for `localhost`, `127.0.0.1` or `[::1]`. Compared character for character, never normalised. |
| `ClientId` | none | Needed by every operation except `DiscoverAsync` and `VerifyAccessTokenAsync`. |
| `ClientSecret` | none | A confidential client. Without it the client is public and sends `client_id` in the body. |
| `ClientAuthMethod` | `client_secret_basic` | Or `client_secret_post`. Both need a secret. |
| `HttpClient` | a shared one | Your own, see below. |
| `Timeout` | 10 s | The time one request may take in all, and one read of the metadata document with its key set. A refresh request takes at most 6 seconds. |
| `ClockTolerance` | 30 s | Clock skew accepted on `exp`, `nbf` and `iat`, kept within 0 to 120 seconds. |
| `TimeProvider` | `TimeProvider.System` | The source of the current time. |
| `OnWarning` | `Trace.TraceWarning` | Receives warnings (see "Dropped answers"). |

A missing or invalid option throws `RakomiConfigurationException` when the client is built, before any request. There
is no default issuer: `https://api.rakomi.com` on its own is the issuer of the Rakomi platform, not of your tenant.

Build one client per issuer and reuse it, for example as a singleton: it is safe for concurrent use, and it keeps the
issuer's metadata for 5 minutes and its keys for the `max-age` the issuer sends (at most 1 hour). Calls that need the
same document share one request.

## Sign a user in

The examples use ASP.NET Core minimal APIs with its session; the package itself does not depend on ASP.NET Core.

```csharp
// 1. Sign-in request: keep the three values in the user's session, redirect the browser.
app.MapGet("/login", async (HttpContext http) =>
{
    RakomiAuthorizationRequest request = await client.BuildAuthorizationRequestAsync("https://app.example.com/callback");
    http.Session.SetString("rakomi.state", request.State);
    http.Session.SetString("rakomi.nonce", request.Nonce);
    http.Session.SetString("rakomi.code_verifier", request.CodeVerifier);
    return Results.Redirect(request.Url.AbsoluteUri);
});

// 2. Callback: check it, then exchange the code.
app.MapGet("/callback", async (HttpContext http) =>
{
    string? state = http.Session.GetString("rakomi.state");
    string? nonce = http.Session.GetString("rakomi.nonce");
    string? codeVerifier = http.Session.GetString("rakomi.code_verifier");
    http.Session.Remove("rakomi.state");
    http.Session.Remove("rakomi.nonce");
    http.Session.Remove("rakomi.code_verifier");

    string code = await client.ValidateCallbackAsync(http.Request.QueryString.Value, state);
    RakomiTokenSet tokens = await client.ExchangeCodeAsync(code, codeVerifier!, "https://app.example.com/callback", nonce);

    string user = tokens.IdTokenClaims!.Value.GetProperty("sub").GetString()!;
    // Sign the user in to your app (a new session or cookie), and keep tokens.RefreshToken on the server.
    return Results.Redirect("/");
});
```

`BuildAuthorizationRequestAsync(redirectUri, scope, extra)` asks for `openid profile email` unless you pass a scope.
The verifier, state and nonce are 32 random bytes each; the challenge is always S256. `extra` may set `prompt`,
`login_hint`, `resource`, `ui_locales`, `max_age` and `acr_values`, nothing else. The redirect URI must have a shape a
Rakomi client can register: `https`; `http` only on `127.0.0.1`, `[::1]` or `localhost`; or a reverse-DNS private-use
scheme such as `com.example.app:/callback`; never a fragment or a `*`.

`ValidateCallbackAsync` takes the raw query string, so a repeated `code`, `state` or `iss` is refused. It compares
`state` in constant time, then `iss`: a Rakomi issuer advertises RFC 9207 in its metadata, so a callback without `iss`,
or with any other value, is refused (`oauth/issuer_mismatch`). An `error` parameter throws `RakomiOAuthException` with
the code `oauth/<error>`, for example `oauth/access_denied`. A callback without a stored sign-in throws
`RakomiStateMismatchException`.

`ExchangeCodeAsync` verifies the ID token of the answer: its signature with the issuer's keys, `iss`, `aud` (your client
ID; a list must contain it and `azp` must be it), `exp`, `iat` and the nonce you stored.

## Refresh tokens

```csharp
RakomiTokenSet tokens = await client.RefreshTokenAsync(storedRefreshToken);
await SaveAsync(tokens.RefreshToken!); // first
await UseAsync(tokens.AccessToken);    // then
```

Rakomi rotates the refresh token on every use. **Store the new refresh token before you use the new access token**; the
old one is spent. An answer without a new refresh token is an error (`oauth/invalid_token_response`).

Calls of one client with the same refresh token at the same time share one request and get the same tokens, also when
they ask for different scopes: the first call's scope is the one asked for. **Several processes do not see each other.**
Two of them sending the same refresh token look like a stolen token to the issuer, so hold a lock of yours from reading
the refresh token to storing the new one.

- When the answer is lost (no response, or a 5xx other than 503 and 521 to 523, within 8 seconds), the request is sent
  once more at once; the issuer hands a rotation whose answer was lost to an identical retry. If that retry does not
  settle it, the call throws `RakomiRefreshOutcomeUnknownException` (`auth/refresh_outcome_unknown`): end the session and
  sign the user in again. Never present that refresh token again.
- A request that was certainly not sent (the name was not found, or the connection or the TLS handshake failed) throws
  `oauth/network_error` and is not retried: the refresh token is still good, try again later. So it is after a
  `RakomiDiscoveryException`.
- A 503, 521 to 523, 429 or 408 throws `oauth/temporarily_unavailable` with `RetryAfterSeconds` (from `Retry-After`, at
  most 120). The token was not used.
- `oauth/invalid_grant` means the refresh token is no longer valid: sign the user in again.

A cancellation token cancels `RefreshTokenAsync` and `ExchangeCodeAsync` until their request is sent. From then on the
call runs to its end, within the timeout: the tokens of an answer nobody reads would be lost while the refresh token or
the code is spent. Do not cancel the storing of the new refresh token either.

## Revoke and sign out

```csharp
await client.RevokeTokenAsync(refreshToken); // RFC 7009; an unknown token is a success too

RakomiEndSessionRequest logout = await client.BuildEndSessionUrlAsync(
    idTokenHint: idToken,
    postLogoutRedirectUri: "https://app.example.com/bye");
http.Session.SetString("logout_state", logout.State);
return Results.Redirect(logout.Url.AbsoluteUri);
```

Compare `logout.State` with the `state` returned to the post-logout redirect URI, then end your app's own session. An
issuer without a revocation or end-session endpoint throws `config/unsupported_operation`.

### Dropped answers

When a token answer cannot be used (no access token, an unknown `token_type`, an `expires_in` that is not an integer, a
refresh without a new refresh token, or an ID token that fails verification), the client revokes the tokens that answer
carried before it throws, so the session it started does not outlive the error: its refresh token first, then, on a code
exchange, its access token. A failed revocation is reported to `OnWarning` without the token and does not change the
error.

## Verify access tokens in your API

```csharp
RakomiVerifiedAccessToken token = await client.VerifyAccessTokenAsync(bearerToken, audience: "https://api.example.com");
string? user = token.UserId;           // null for a machine-to-machine token
string? issuedTo = token.ClientId;     // the client the token was issued to
string? tenant = token.Claims.GetProperty("tenant_id").GetString();
```

- `audience`: the resource your API is known as; `aud` must be exactly that string.
- Without `audience`, `aud` must be the Rakomi platform audience and `requiredTenantId` is mandatory.
- `requiredClientId` also pins the client the token was issued to.

Verification accepts only RS256, PS256 and ES256. The key is chosen by `kid` from the issuer's own key set (`jku`, `x5u`,
`jwk` and `x5c` in the header are ignored), and the algorithm is the key's: a header naming another one is refused. It
checks `typ` (`at+jwt`), `iss` exactly, `aud`, `exp`, `nbf`, `iat` (at most 3660 seconds old), the required claims (`sub`,
`tenant_id`, `iss`, `aud`, `exp`, `iat`, `jti`, plus `sid` and `email` for a user token; a guest, `token.IsAnonymous`, has
no email), `rkm_env`, and the issuer's `revocation_epoch`. The client is the `client_id` claim, else `azp`; two different
ones are refused. Tokens bound to a DPoP key (`cnf.jkt`) are refused by this method. Failures throw
`RakomiTokenException`.

A key set older than 5 minutes is read again in the background while the kept one is still used, until its `max-age` has
passed.

## Errors

Every failure is a `RakomiException` with a stable `Code` for your code to compare, except a `null` argument where none is
allowed (`ArgumentNullException`) and a cancelled call (`OperationCanceledException`):

| Class | Codes |
|---|---|
| `RakomiConfigurationException` | `config/missing_issuer`, `config/invalid_issuer`, `config/missing_client_id`, `config/invalid_option`, `config/missing_pin`, `config/missing_nonce`, `config/unsupported_operation` |
| `RakomiDiscoveryException` | `discovery/failed`, `discovery/issuer_mismatch`, `discovery/timeout`, `discovery/too_large`, `discovery/invalid_document`; from `RakomiDiscovery` also `config/missing_issuer` and `config/invalid_issuer` |
| `RakomiStateMismatchException` | `state/mismatch` |
| `RakomiOAuthException` | `oauth/<error>` as the server sent it (`oauth/invalid_grant`, `oauth/invalid_client`, `oauth/access_denied`, …; an unknown one as `oauth/server_error`), `oauth/issuer_mismatch`, `oauth/invalid_token_response`, `oauth/network_error`, `oauth/temporarily_unavailable` |
| `RakomiRefreshOutcomeUnknownException` | `auth/refresh_outcome_unknown` |
| `RakomiTokenException` | `token/malformed`, `token/invalid_algorithm`, `token/invalid_signature`, `token/invalid_issuer`, `token/invalid_audience`, `token/invalid_type`, `token/expired`, `token/not_yet_valid`, `token/missing_claims`, `token/revoked`, `token/tenant_mismatch`, `token/client_mismatch`, `token/client_id_conflict`, `token/invalid_nonce`, `token/invalid_dpop_proof`, `jwks/fetch_failed`, `jwks/no_matching_key`, `auth/environment_mismatch` |

When the server answered, the exception also has `Status`, `Error`, `ErrorDescription`, `RequestId` and
`RetryAfterSeconds`. Messages never contain the client secret, a code, a PKCE verifier or a token, and the exception an
`HttpClient` or its handler threw is not kept as `InnerException`.

## Your own HttpClient

Set `HttpClient` to route requests through a proxy or handlers of yours. It must verify TLS certificates and not follow
redirects (`AllowAutoRedirect = false`): the answer of a followed redirect is not used, but a client that follows one has
already sent the request there.

It must not send a POST again on its own either. Leave the client's token requests out of a retry policy: a refresh token
sent again looks like a stolen one. The client gives the content of a request once only, so a handler that retries gets
an `IOException`; a handler that first buffers the content (reads it as a string, for example) goes around that.

The client knows that a request was not sent when nothing read its content. A handler of yours that reads the content
before it connects throws `RakomiRequestNotSentException` when it certainly did not send it.

## Discovery

`client.DiscoverAsync()` returns the issuer's metadata and key set. `RakomiDiscovery.DiscoverAsync` does the same without
a client:

```csharp
RakomiDiscoveryResult result = await RakomiDiscovery.DiscoverAsync(new Uri("https://api.rakomi.com/t/tn_…"));

Console.WriteLine(result.Metadata.TokenEndpoint);
foreach (RakomiJsonWebKey key in result.Keys.Keys)
{
    Console.WriteLine($"{key.KeyId} {key.KeyType} {key.Algorithm}");
}
```

It reads the issuer's OAuth 2.0 Authorization Server Metadata (RFC 8414,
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
- `jwks_uri` and every `*_endpoint` member except `authorization_endpoint` and `end_session_endpoint` is on the origin
  (scheme, host, port) the document was read from;
- no response redirects: a redirect response is not followed, and a response that your `HttpClient` obtained by
  following a redirect is refused;
- the key set has at least one key, each with a `kty` and no private key members;
- every response arrives within one timeout for the whole call (10 seconds by default).

Plain HTTP is accepted only for local development: for an issuer on `localhost`, `127.0.0.1` or `[::1]` (written
exactly so), and then only for URLs on one of those hosts.

An overload takes your own `HttpClient` and timeout:

```csharp
RakomiDiscoveryResult result = await RakomiDiscovery.DiscoverAsync(
    new Uri("https://api.rakomi.com/t/tn_…"), httpClient, TimeSpan.FromSeconds(5), cancellationToken);
```

License: MIT.
