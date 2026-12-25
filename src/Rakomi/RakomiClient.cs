// SPDX-License-Identifier: MIT
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace Rakomi;

/// <summary>
/// A client of one Rakomi issuer: the authorization code flow with PKCE, the callback check, the code exchange, refresh
/// with rotation, revocation, RP-initiated logout and access-token verification for an API.
/// </summary>
/// <remarks>
/// <para>Build one client per issuer and reuse it (a singleton in ASP.NET Core): it keeps the issuer's metadata for 5
/// minutes and its keys for the <c>max-age</c> the issuer sends, at most 1 hour. It is safe for concurrent use; calls that
/// need the same document share one request.</para>
/// <para>Every failure is a <see cref="RakomiException"/> with a stable <see cref="RakomiException.Code"/>, but for a
/// <see langword="null"/> argument where none is allowed (<see cref="ArgumentNullException"/>) and a cancelled call
/// (<see cref="OperationCanceledException"/>).</para>
/// </remarks>
public sealed class RakomiClient
{
    /// <summary>The scope of an authorization request unless one is given.</summary>
    public const string DefaultScope = "openid profile email";

    private const int DiscoveryTtl = 300;
    private const int KeysMaxAge = 3600;

    /// <summary>Age at which a key set that is still usable is read again, and the shortest time between two such reads.</summary>
    private const int KeysRefreshAge = 300;
    private const int KeysRefreshInterval = 30;

    /// <summary>Seconds a failed read answers every call that needs its document, before the issuer is asked again.</summary>
    private const int FailurePause = 5;

    /// <summary>Seconds after the first send within which a refresh whose answer was lost is sent once more.</summary>
    private const int RetryDeadline = 8;
    private const int MaxClockTolerance = 120;
    private const int MaxAccessTokenAge = 3660;
    private const int MaxRetryAfter = 120;
    private const string PlatformAudience = "https://api.rakomi.com";
    private const string Basic = "client_secret_basic";
    private const string Post = "client_secret_post";

    /// <summary>A refresh request never takes longer, whatever the client's timeout.</summary>
    private static readonly TimeSpan RefreshTimeout = TimeSpan.FromSeconds(6);

    private static readonly string[] ExtraParameters = { "prompt", "login_hint", "resource", "ui_locales", "max_age", "acr_values" };
    private static readonly string[] DefinitiveRefreshErrors = { "invalid_grant", "invalid_client", "unauthorized_client", "access_denied" };

    /// <summary>
    /// RFC 6749 section 5.2, RFC 7009, OpenID Connect Core 3.1.2.6, RFC 8707 and RFC 9449 error codes, kept as
    /// <c>oauth/&lt;error&gt;</c>; any other value becomes <c>oauth/server_error</c> with the value in <c>Error</c>.
    /// </summary>
    private static readonly HashSet<string> OAuthErrors = new(StringComparer.Ordinal)
    {
        "invalid_request", "invalid_client", "invalid_grant", "unauthorized_client", "unsupported_grant_type", "invalid_scope",
        "access_denied", "unsupported_response_type", "server_error", "temporarily_unavailable", "unsupported_token_type",
        "invalid_token", "insufficient_scope", "interaction_required", "login_required", "account_selection_required",
        "consent_required", "invalid_request_uri", "invalid_request_object", "request_not_supported",
        "request_uri_not_supported", "registration_not_supported", "invalid_target", "invalid_dpop_proof", "use_dpop_nonce",
    };

    private static readonly JsonElement EmptyObject = Json.Object("{}"u8.ToArray())!.Value;

    private readonly string? _clientSecret;
    private readonly string? _authMethod;
    private readonly HttpClient _http;
    private readonly TimeSpan _timeout;
    private readonly double _clockTolerance;
    private readonly TimeProvider _time;
    private readonly Action<string> _onWarning;

    /// <summary>Guards every field below. Nothing is awaited while it is held.</summary>
    private readonly object _gate = new();
    private readonly Dictionary<string, Task<RakomiTokenSet>> _refreshing = new(StringComparer.Ordinal);
    private Discovered? _discovery;
    private Failure? _discoveryFailure;
    private Task<Discovered>? _discovering;
    private KeySet? _keys;
    private Failure? _keysFailure;
    private Task<KeySet>? _readingKeys;

    /// <summary>Creates a client. No request is sent.</summary>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> is null.</exception>
    /// <exception cref="RakomiConfigurationException">An option is missing or invalid.</exception>
    public RakomiClient(RakomiClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        Issuer = options.Issuer ?? string.Empty;
        try
        {
            RakomiDiscovery.UrisOf(Issuer);
        }
        catch (RakomiDiscoveryException ex)
        {
            throw new RakomiConfigurationException(
                ex.Code == "config/missing_issuer"
                    ? "The issuer is missing: pass the exact iss of the environment whose users sign in."
                    : ex.Message,
                ex.Code);
        }

        if (options.ClientId?.Length == 0 || options.ClientSecret?.Length == 0)
        {
            throw new RakomiConfigurationException((options.ClientId?.Length == 0 ? "ClientId" : "ClientSecret") + " must not be empty.");
        }

        if (options.ClientAuthMethod is not (null or Basic or Post))
        {
            throw new RakomiConfigurationException($"ClientAuthMethod must be {Basic} or {Post}.");
        }

        if (options.ClientAuthMethod is not null && options.ClientSecret is null)
        {
            throw new RakomiConfigurationException(options.ClientAuthMethod + " needs a ClientSecret.");
        }

        if (options.Timeout <= TimeSpan.Zero || options.Timeout.TotalMilliseconds > int.MaxValue)
        {
            throw new RakomiConfigurationException("Timeout must be positive and finite.");
        }

        ClientId = options.ClientId;
        _clientSecret = options.ClientSecret;
        _authMethod = options.ClientSecret is null ? null : options.ClientAuthMethod ?? Basic;
        _http = options.HttpClient ?? RakomiDiscovery.SharedClient.Value;
        _timeout = options.Timeout;
        _clockTolerance = Math.Clamp(options.ClockTolerance.TotalSeconds, 0, MaxClockTolerance);
        _time = options.TimeProvider ?? TimeProvider.System;
        _onWarning = options.OnWarning ?? (static message => Trace.TraceWarning(message));
    }

    /// <summary>The issuer, exactly as given.</summary>
    public string Issuer { get; }

    /// <summary>The client ID, if one was given.</summary>
    public string? ClientId { get; }

    /// <summary>
    /// The issuer's metadata (RFC 8414, then OpenID Connect discovery) and key set, kept by this client for 300 seconds.
    /// After a failed read the issuer is asked again 5 seconds later at the earliest.
    /// </summary>
    /// <param name="cancellationToken">Ends the wait of this call; a read other calls share goes on.</param>
    /// <exception cref="RakomiDiscoveryException">Discovery failed.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    public async Task<RakomiDiscoveryResult> DiscoverAsync(CancellationToken cancellationToken = default)
        => (await CurrentDiscoveryAsync(cancellationToken).ConfigureAwait(false)).Result;

    /// <summary>
    /// A new authorization request: the URL to redirect the browser to, with PKCE S256 and a fresh state and nonce. Keep
    /// its state, nonce and code verifier in the user's session until the callback; this client keeps none of them.
    /// </summary>
    /// <param name="redirectUri">The redirect URI registered for the client, exactly.</param>
    /// <param name="scope">The scope.</param>
    /// <param name="extra"><c>prompt</c>, <c>login_hint</c>, <c>resource</c>, <c>ui_locales</c>, <c>max_age</c> and
    /// <c>acr_values</c> only.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    /// <exception cref="RakomiException">An argument was refused or discovery failed.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    public async Task<RakomiAuthorizationRequest> BuildAuthorizationRequestAsync(
        string redirectUri,
        string scope = DefaultScope,
        IReadOnlyDictionary<string, string>? extra = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(redirectUri);
        ArgumentNullException.ThrowIfNull(scope);
        string clientId = RequireClientId();
        foreach ((string name, string value) in extra ?? new Dictionary<string, string>())
        {
            if (Array.IndexOf(ExtraParameters, name) < 0)
            {
                throw new RakomiConfigurationException($"extra may set {string.Join(", ", ExtraParameters)} only.");
            }

            if (value is null)
            {
                throw new RakomiConfigurationException($"extra {name} must not be null.");
            }
        }

        CheckRedirectUri(redirectUri, nameof(redirectUri));
        if (string.IsNullOrWhiteSpace(scope))
        {
            throw new RakomiConfigurationException("scope must not be empty.");
        }

        Discovered discovered = await CurrentDiscoveryAsync(cancellationToken).ConfigureAwait(false);
        string codeVerifier = RandomValue();
        string state = RandomValue();
        string nonce = RandomValue();
        Form parameters = new()
        {
            { "response_type", "code" },
            { "client_id", clientId },
            { "redirect_uri", redirectUri },
            { "scope", scope },
            { "state", state },
            { "nonce", nonce },
            { "code_challenge", Base64Url.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(codeVerifier))) },
            { "code_challenge_method", "S256" },
        };
        foreach ((string name, string value) in extra ?? new Dictionary<string, string>())
        {
            parameters.Add(name, value);
        }

        return new RakomiAuthorizationRequest
        {
            Url = parameters.AppendedTo(discovered.Result.Metadata.AuthorizationEndpoint),
            State = state,
            Nonce = nonce,
            CodeVerifier = codeVerifier,
        };
    }

    /// <summary>
    /// Checks the parameters the authorization server sent to the redirect URI and returns the authorization code. The
    /// state must equal <paramref name="expectedState"/> (compared in constant time). When the issuer advertises RFC 9207,
    /// <c>iss</c> must be present and equal the issuer exactly; when it is present it is always compared. A repeated
    /// <c>code</c>, <c>state</c> or <c>iss</c> is refused (RFC 6749, section 3.1).
    /// </summary>
    /// <param name="query">The raw query string of the callback, with or without its <c>?</c>
    /// (<c>Request.QueryString.Value</c> in ASP.NET Core).</param>
    /// <param name="expectedState">The state kept for this sign-in; null (no sign-in in the session) never matches.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    /// <exception cref="RakomiStateMismatchException">The state is not the one kept.</exception>
    /// <exception cref="RakomiOAuthException">The issuer does not match, or the server answered with an <c>error</c>
    /// (<c>oauth/&lt;error&gt;</c>).</exception>
    /// <exception cref="RakomiDiscoveryException">Discovery failed.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    public async Task<string> ValidateCallbackAsync(string? query, string? expectedState, CancellationToken cancellationToken = default)
    {
        Dictionary<string, string> parameters = ParseQuery(query ?? string.Empty);
        if (string.IsNullOrEmpty(expectedState) || !parameters.TryGetValue("state", out string? state) || !SameSecret(expectedState, state))
        {
            throw new RakomiStateMismatchException();
        }

        bool refused = parameters.TryGetValue("iss", out string? iss)
            ? !string.Equals(iss, Issuer, StringComparison.Ordinal)
            : Json.IsTrue(
                (await CurrentDiscoveryAsync(cancellationToken).ConfigureAwait(false)).Result.Metadata.Document,
                "authorization_response_iss_parameter_supported");
        if (refused)
        {
            throw new RakomiOAuthException("The callback does not name the configured issuer in iss.", "oauth/issuer_mismatch");
        }

        if (parameters.TryGetValue("error", out string? error))
        {
            throw OAuthError("The authorization server answered with an error", error, parameters.GetValueOrDefault("error_description"));
        }

        return parameters.GetValueOrDefault("code") is { Length: > 0 } code
            ? code
            : throw new RakomiOAuthException("The callback carries no authorization code.", "oauth/invalid_request");
    }

    /// <summary>
    /// Exchanges an authorization code at the token endpoint and verifies the ID token of the answer with the nonce kept
    /// for this sign-in.
    /// </summary>
    /// <param name="code">The code <see cref="ValidateCallbackAsync"/> returned.</param>
    /// <param name="codeVerifier">The PKCE verifier kept for this sign-in.</param>
    /// <param name="redirectUri">The redirect URI of the authorization request.</param>
    /// <param name="nonce">The nonce kept for this sign-in. A missing or empty one is refused before any request
    /// (<c>config/missing_nonce</c>): without it the ID token's nonce would go unchecked.</param>
    /// <param name="cancellationToken">Cancels the call until its request is sent. From then on the call runs to its end
    /// (within the timeout), because an answer nobody reads would leave a session nobody can end.</param>
    /// <exception cref="RakomiException">The exchange failed.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled before the request
    /// was sent.</exception>
    public async Task<RakomiTokenSet> ExchangeCodeAsync(
        string code,
        string codeVerifier,
        string redirectUri,
        string? nonce,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(code);
        ArgumentNullException.ThrowIfNull(codeVerifier);
        ArgumentNullException.ThrowIfNull(redirectUri);
        RequireClientId();
        if (string.IsNullOrEmpty(nonce))
        {
            throw new RakomiConfigurationException("ExchangeCodeAsync needs the nonce kept for this sign-in.", "config/missing_nonce");
        }

        Uri endpoint = (await CurrentDiscoveryAsync(cancellationToken).ConfigureAwait(false)).Result.Metadata.TokenEndpoint;
        cancellationToken.ThrowIfCancellationRequested();
        Form form = new()
        {
            { "grant_type", "authorization_code" },
            { "code", code },
            { "redirect_uri", redirectUri },
            { "code_verifier", codeVerifier },
        };
        Answer answer = await SendAsync(endpoint, form, _timeout, CancellationToken.None).ConfigureAwait(false) ?? throw NoAnswer();
        return await TokenAnswerAsync(answer, nonce, refresh: false).ConfigureAwait(false);
    }

    /// <summary>
    /// Refreshes tokens. Rakomi rotates the refresh token on every use: store the new refresh token BEFORE you use the new
    /// access token.
    /// </summary>
    /// <remarks>
    /// <para>After a lost answer (none, or a 5xx other than 503 and 521 to 523, within 8 seconds) the request is sent once
    /// more at once; if that does not settle it, <see cref="RakomiRefreshOutcomeUnknownException"/>: end the session and
    /// never present that refresh token again. A request that was never sent (the issuer's name not found, no connection) is
    /// <see cref="RakomiOAuthException"/> <c>oauth/network_error</c>: the refresh token is still good, try again later. So it
    /// is after a <see cref="RakomiDiscoveryException"/>: nothing was sent.</para>
    /// <para>Calls of this client with the same refresh token at the same time share one request and get the same tokens,
    /// also when their scopes differ: the first one's scope is asked for. Processes and other clients do not see each
    /// other: hold a lock of yours from reading the refresh token to storing the new one.</para>
    /// </remarks>
    /// <param name="refreshToken">The refresh token.</param>
    /// <param name="scope">A narrower scope, if any.</param>
    /// <param name="cancellationToken">Cancels the call until its request is sent. From then on the call runs to its end
    /// (within 6 seconds per request), because the tokens of an answer nobody reads are lost and the refresh token is
    /// spent.</param>
    /// <exception cref="RakomiException">The refresh failed.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled before the request
    /// was sent.</exception>
    public async Task<RakomiTokenSet> RefreshTokenAsync(string refreshToken, string? scope = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(refreshToken);
        RequireClientId();
        Uri endpoint = (await CurrentDiscoveryAsync(cancellationToken).ConfigureAwait(false)).Result.Metadata.TokenEndpoint;
        cancellationToken.ThrowIfCancellationRequested();
        Task<RakomiTokenSet>? flight;
        lock (_gate)
        {
            if (!_refreshing.TryGetValue(refreshToken, out flight))
            {
                flight = Task.Run(() => RefreshOnceAsync(endpoint, refreshToken, scope), CancellationToken.None);
                _refreshing.Add(refreshToken, flight);
            }
        }

        return await flight.ConfigureAwait(false);
    }

    /// <summary>
    /// Revokes a token (RFC 7009) with the client's authentication. A token the server does not know is a success too.
    /// </summary>
    /// <param name="token">The token.</param>
    /// <param name="tokenTypeHint"><c>refresh_token</c>, <c>access_token</c>, or null for none.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    /// <exception cref="RakomiException">The revocation failed, or the issuer publishes no revocation endpoint
    /// (<c>config/unsupported_operation</c>).</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    public async Task RevokeTokenAsync(string token, string? tokenTypeHint = "refresh_token", CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(token);
        RequireClientId();
        Uri endpoint = (await CurrentDiscoveryAsync(cancellationToken).ConfigureAwait(false)).Result.Metadata.RevocationEndpoint
            ?? throw new RakomiConfigurationException("The issuer publishes no revocation_endpoint.", "config/unsupported_operation");
        Form form = new() { { "token", token } };
        if (tokenTypeHint is not null)
        {
            form.Add("token_type_hint", tokenTypeHint);
        }

        Answer answer = await SendAsync(endpoint, form, _timeout, cancellationToken).ConfigureAwait(false) ?? throw NoAnswer();
        if (answer.Status is < 200 or > 299)
        {
            throw EndpointError(answer, "revocation_endpoint");
        }
    }

    /// <summary>
    /// The RP-initiated logout URL (OpenID Connect RP-Initiated Logout 1.0). No request to the end-session endpoint is sent:
    /// redirect the browser to it, and keep the state to compare with the one returned to
    /// <paramref name="postLogoutRedirectUri"/>.
    /// </summary>
    /// <param name="idTokenHint">The ID token of the session.</param>
    /// <param name="postLogoutRedirectUri">Where the browser returns, exactly as registered for the client.</param>
    /// <param name="state">The state; a fresh random one when null.</param>
    /// <param name="uiLocales">The languages of the sign-out page.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    /// <exception cref="RakomiException">An argument was refused, discovery failed, or the issuer publishes no end-session
    /// endpoint (<c>config/unsupported_operation</c>).</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    public async Task<RakomiEndSessionRequest> BuildEndSessionUrlAsync(
        string? idTokenHint = null,
        string? postLogoutRedirectUri = null,
        string? state = null,
        string? uiLocales = null,
        CancellationToken cancellationToken = default)
    {
        Form parameters = new() { { "client_id", RequireClientId() } };
        if (postLogoutRedirectUri is not null)
        {
            CheckRedirectUri(postLogoutRedirectUri, nameof(postLogoutRedirectUri));
        }

        Uri endpoint = (await CurrentDiscoveryAsync(cancellationToken).ConfigureAwait(false)).Result.Metadata.EndSessionEndpoint
            ?? throw new RakomiConfigurationException("The issuer publishes no end_session_endpoint.", "config/unsupported_operation");
        state ??= RandomValue();
        foreach ((string name, string? value) in new[]
        {
            ("id_token_hint", idTokenHint), ("post_logout_redirect_uri", postLogoutRedirectUri), ("ui_locales", uiLocales), ("state", state),
        })
        {
            if (value is not null)
            {
                parameters.Add(name, value);
            }
        }

        return new RakomiEndSessionRequest { Url = parameters.AppendedTo(endpoint), State = state };
    }

    /// <summary>Verifies an access token for an API (a resource server).</summary>
    /// <param name="token">The token.</param>
    /// <param name="audience">The resource your API is registered as; <c>aud</c> must be exactly that string. Without it
    /// <c>aud</c> must be the Rakomi platform audience, and <paramref name="requiredTenantId"/> is mandatory.</param>
    /// <param name="requiredTenantId">Pins the tenant (<c>tenant_id</c>).</param>
    /// <param name="requiredClientId">Pins the client the token was issued to.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    /// <exception cref="RakomiTokenException">The token does not verify.</exception>
    /// <exception cref="RakomiConfigurationException">A pin is empty or missing.</exception>
    /// <exception cref="RakomiDiscoveryException">Discovery failed.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    public async Task<RakomiVerifiedAccessToken> VerifyAccessTokenAsync(
        string token,
        string? audience = null,
        string? requiredTenantId = null,
        string? requiredClientId = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(token);
        if (audience?.Length == 0 || requiredTenantId?.Length == 0 || requiredClientId?.Length == 0)
        {
            throw new RakomiConfigurationException("audience, requiredTenantId and requiredClientId, when given, must not be empty.");
        }

        if (audience is null && requiredTenantId is null)
        {
            throw new RakomiConfigurationException("Without an audience, requiredTenantId is mandatory.", "config/missing_pin");
        }

        (JsonElement claims, long? epoch) = await VerifiedClaimsAsync(token, accessToken: true, cancellationToken).ConfigureAwait(false);

        // iss and aud first: a token without one is a wrong issuer or audience.
        CheckIssuer(claims);
        if (Json.Text(claims, "aud") != (audience ?? PlatformAudience))
        {
            throw new RakomiTokenException("The token is not for this audience.", "token/invalid_audience");
        }

        string? clientId = TokenClientId(claims);
        bool isM2M = Json.IsTrue(claims, "m2m");

        // A guest (anonymous sign-in) has no email until the account is claimed.
        bool isAnonymous = Json.IsTrue(claims, "is_anonymous");
        if (isM2M && clientId is null)
        {
            throw new RakomiTokenException("A machine-to-machine token names no client.", "token/missing_claims");
        }

        RequireClaims(claims, "sub", "tenant_id", "exp", "iat", "jti");
        if (!isM2M)
        {
            RequireClaims(claims, "sid");
            if (!isAnonymous && Json.Text(claims, "email") is null)
            {
                throw new RakomiTokenException("The token has no usable email.", "token/missing_claims");
            }
        }

        double issuedAt = CheckTimes(claims);
        double now = UnixNow();
        if (now - issuedAt > MaxAccessTokenAge + _clockTolerance)
        {
            throw new RakomiTokenException("The token was issued too long ago.", "token/expired");
        }

        if (Json.Text(claims, "rkm_env") is null)
        {
            throw new RakomiTokenException("The token names no environment.", "auth/environment_mismatch");
        }

        if (epoch <= now && issuedAt < epoch)
        {
            throw new RakomiTokenException("The token was issued before the issuer's revocation epoch.", "token/revoked");
        }

        if (Json.Member(claims, "cnf") is { ValueKind: JsonValueKind.Object } confirmation && confirmation.TryGetProperty("jkt", out _))
        {
            throw new RakomiTokenException("DPoP-bound tokens are not verified by this method.", "token/invalid_dpop_proof");
        }

        if (requiredTenantId is not null && Json.Text(claims, "tenant_id") != requiredTenantId)
        {
            throw new RakomiTokenException("The token is for another tenant.", "token/tenant_mismatch");
        }

        if (requiredClientId is not null && clientId != requiredClientId)
        {
            throw new RakomiTokenException("The token was issued to another client.", "token/client_mismatch");
        }

        string subject = Json.Text(claims, "sub") ?? throw new RakomiTokenException("The token has no usable sub.", "token/missing_claims");
        return new RakomiVerifiedAccessToken
        {
            Claims = claims,
            ClientId = clientId,
            UserId = isM2M ? null : subject,
            IsM2M = isM2M,
            IsAnonymous = isAnonymous,
        };
    }

    // ── time ──────────────────────────────────────────────────────────────────────────────────────────────────────

    /// <summary>The monotonic clock and the wall clock, now.</summary>
    private Moment Now() => new(_time.GetTimestamp(), _time.GetUtcNow());

    /// <summary>
    /// Seconds since <paramref name="moment"/>: the larger of the two clocks' answers. The monotonic one can stop while the
    /// machine sleeps, the other can be set back; either alone could allow a retry the server treats as reuse.
    /// </summary>
    private double Age(Moment moment)
        => Math.Max(_time.GetElapsedTime(moment.Timestamp).TotalSeconds, (_time.GetUtcNow() - moment.Utc).TotalSeconds);

    private double UnixNow() => _time.GetUtcNow().ToUnixTimeMilliseconds() / 1000.0;

    // ── token endpoint ────────────────────────────────────────────────────────────────────────────────────────────

    private async Task<RakomiTokenSet> RefreshOnceAsync(Uri endpoint, string refreshToken, string? scope)
    {
        try
        {
            Form form = new() { { "grant_type", "refresh_token" }, { "refresh_token", refreshToken } };
            if (scope is not null)
            {
                form.Add("scope", scope);
            }

            TimeSpan timeout = _timeout < RefreshTimeout ? _timeout : RefreshTimeout;
            Moment started = Now();

            // Throws when it was not sent: the token is still good.
            Answer? first = await SendAsync(endpoint, form, timeout, CancellationToken.None).ConfigureAwait(false);
            if (first is not null && !IsLost(first.Status))
            {
                return await TokenAnswerAsync(first, null, refresh: true).ConfigureAwait(false);
            }

            if (Age(started) > RetryDeadline)
            {
                throw new RakomiRefreshOutcomeUnknownException();
            }

            Answer? second;
            try
            {
                second = await SendAsync(endpoint, form, timeout, CancellationToken.None).ConfigureAwait(false);
            }
            catch (RakomiOAuthException)
            {
                second = null; // not sent, but the first one may have rotated the token
            }

            return second is not null && IsSettled(second)
                ? await TokenAnswerAsync(second, null, refresh: true).ConfigureAwait(false)
                : throw new RakomiRefreshOutcomeUnknownException();
        }
        finally
        {
            lock (_gate)
            {
                _refreshing.Remove(refreshToken);
            }
        }
    }

    /// <summary>A 5xx after which the server may have rotated the token.</summary>
    private static bool IsLost(int status) => status is >= 500 and <= 599 and not (503 or 521 or 522 or 523);

    private static bool IsTransient(int status) => status is 503 or 521 or 522 or 523 or 429 or 408;

    /// <summary>A success or a rejection that ends the session.</summary>
    private static bool IsSettled(Answer answer)
    {
        if (answer.Status is >= 200 and <= 299)
        {
            return true;
        }

        if (answer.Status >= 500 || IsTransient(answer.Status))
        {
            return false;
        }

        JsonElement? error = Json.Member(answer.Body, "error");
        return error is null
            ? answer.Status == 401
            : Array.IndexOf(DefinitiveRefreshErrors, Json.Text(answer.Body, "error")) >= 0;
    }

    /// <summary>
    /// POSTs a form with the client's authentication (RFC 6749, section 2.3). Null when no answer arrived, or only one of
    /// another URL (the <see cref="HttpClient"/> followed a redirect). What a failure says may quote the request, so it is
    /// not kept.
    /// </summary>
    /// <exception cref="RakomiOAuthException"><c>oauth/network_error</c>: the request was certainly not sent.</exception>
    private async Task<Answer?> SendAsync(Uri endpoint, Form form, TimeSpan timeout, CancellationToken cancellationToken)
    {
        using FormRequestContent content = new(Authenticated(form).ToBytes());
        using HttpRequestMessage request = new(HttpMethod.Post, endpoint) { Content = content };
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        if (_authMethod == Basic)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue(
                "Basic",
                Convert.ToBase64String(Encoding.ASCII.GetBytes(Form.Encode(ClientId!) + ":" + Form.Encode(_clientSecret!))));
        }

        using CancellationTokenSource timer = new(timeout, _time);
        using CancellationTokenSource limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timer.Token);
        try
        {
            using HttpResponseMessage response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, limit.Token).ConfigureAwait(false);
            if (response.RequestMessage?.RequestUri is Uri final && final.AbsoluteUri != endpoint.AbsoluteUri)
            {
                return null;
            }

            byte[] body = await RakomiDiscovery.ReadBoundedAsync(response.Content, "the endpoint", limit.Token).ConfigureAwait(false);
            return new Answer((int)response.StatusCode, Header(response, "X-Request-Id"), Header(response, "Retry-After"), Json.Object(body) ?? EmptyObject);
        }
        catch (Exception ex) when (!RakomiDiscovery.IsFatal(ex))
        {
            bool notSent = content.GiveUp() || SaysNotSent(ex);

            // A new exception: the one a handler threw can carry the URL in its message or inner exception.
            cancellationToken.ThrowIfCancellationRequested();
            return notSent
                ? throw new RakomiOAuthException("The request was not sent to the authorization server.", "oauth/network_error")
                : null;
        }
    }

    private Form Authenticated(Form form)
    {
        if (_authMethod == Basic)
        {
            return form;
        }

        Form authenticated = new(form) { { "client_id", ClientId! } };
        if (_authMethod == Post)
        {
            authenticated.Add("client_secret", _clientSecret!);
        }

        return authenticated;
    }

    private static bool SaysNotSent(Exception? ex)
    {
        for (; ex is not null; ex = ex.InnerException)
        {
            if (ex is RakomiRequestNotSentException)
            {
                return true;
            }
        }

        return false;
    }

    private static string? Header(HttpResponseMessage response, string name)
        => response.Headers.NonValidated.TryGetValues(name, out HeaderStringValues values) && values.ToString() is { Length: > 0 } text ? text : null;

    private async Task<RakomiTokenSet> TokenAnswerAsync(Answer answer, string? nonce, bool refresh)
    {
        if (answer.Status is < 200 or > 299)
        {
            throw EndpointError(answer, "token_endpoint");
        }

        JsonElement body = answer.Body;
        string? accessToken = Json.Text(body, "access_token");
        string? successor = Json.Text(body, "refresh_token");
        string? idToken = Json.Member(body, "id_token") is { ValueKind: JsonValueKind.String } text ? text.GetString() : null;
        try
        {
            if (UnusableReason(body, refresh) is string reason)
            {
                throw new RakomiOAuthException($"The token answer {reason}.", "oauth/invalid_token_response");
            }

            return new RakomiTokenSet
            {
                AccessToken = accessToken!,
                TokenType = Json.Text(body, "token_type")!,
                ExpiresIn = Json.Member(body, "expires_in")?.GetInt64(),
                RefreshToken = successor,
                IdToken = idToken,
                Scope = Json.Member(body, "scope") is { ValueKind: JsonValueKind.String } scope ? scope.GetString() : null,
                IdTokenClaims = idToken is null ? null : await VerifyIdTokenAsync(idToken, nonce).ConfigureAwait(false),
            };
        }
        catch (RakomiException)
        {
            // The tokens of an answer this client drops are revoked (RFC 7009), so the session it started does not outlive
            // the error: the refresh token first, then, on a code exchange, the access token, whether or not the first
            // revocation succeeded.
            await RevokeDroppedAsync(successor, "refresh_token").ConfigureAwait(false);
            if (!refresh)
            {
                await RevokeDroppedAsync(accessToken, "access_token").ConfigureAwait(false);
            }

            throw;
        }
    }

    private static string? UnusableReason(JsonElement body, bool refresh)
    {
        string? type = Json.Text(body, "token_type");
        if (Json.Text(body, "access_token") is null)
        {
            return "has no access_token";
        }

        if (!string.Equals(type, "bearer", StringComparison.OrdinalIgnoreCase) && !string.Equals(type, "dpop", StringComparison.OrdinalIgnoreCase))
        {
            return "has no usable token_type";
        }

        if (Json.Member(body, "expires_in") is JsonElement expiresIn && !(expiresIn.ValueKind == JsonValueKind.Number && expiresIn.TryGetInt64(out _)))
        {
            return "has an expires_in that is not an integer";
        }

        if (Json.Member(body, "id_token") is JsonElement idToken && idToken.ValueKind != JsonValueKind.String)
        {
            return "has an id_token that is not a string";
        }

        return refresh && Json.Text(body, "refresh_token") is null ? "has no new refresh_token" : null;
    }

    private async Task RevokeDroppedAsync(string? token, string tokenTypeHint)
    {
        if (token is null)
        {
            return;
        }

        try
        {
            await RevokeTokenAsync(token, tokenTypeHint, CancellationToken.None).ConfigureAwait(false);
        }
        catch (RakomiException ex)
        {
            Warn($"the {tokenTypeHint.Replace('_', ' ')} of a dropped token answer was not revoked ({ex.Code})");
        }
    }

    /// <summary>A handler of warnings that throws changes nothing.</summary>
    private void Warn(string message)
    {
        try
        {
            _onWarning("rakomi: " + message);
        }
        catch (Exception ex) when (!RakomiDiscovery.IsFatal(ex))
        {
        }
    }

    private RakomiOAuthException EndpointError(Answer answer, string endpoint)
    {
        string? requestId = answer.RequestId ?? Json.Text(answer.Body, "request_id");
        JsonElement? error = Json.Member(answer.Body, "error");
        if (IsTransient(answer.Status))
        {
            return new RakomiOAuthException($"The {endpoint} is temporarily unavailable (HTTP {answer.Status}).", "oauth/temporarily_unavailable")
            {
                Status = answer.Status,
                Error = Json.Text(answer.Body, "error"),
                RequestId = requestId,
                RetryAfterSeconds = RetryAfter(answer.RetryAfter),
            };
        }

        return OAuthError(
            $"The {endpoint} answered HTTP {answer.Status}",
            error is null && answer.Status == 401 ? "invalid_client" : Json.Text(answer.Body, "error"),
            Json.Member(answer.Body, "error_description") is { ValueKind: JsonValueKind.String } description ? description.GetString() : null,
            answer.Status,
            requestId);
    }

    private static RakomiOAuthException OAuthError(string message, string? error, string? description, int? status = null, string? requestId = null)
    {
        bool known = error is not null && OAuthErrors.Contains(error);
        return new RakomiOAuthException(message + (known ? $" ({error})." : "."), known ? "oauth/" + error : "oauth/server_error")
        {
            Status = status,
            Error = string.IsNullOrEmpty(error) ? null : error,
            ErrorDescription = description,
            RequestId = requestId,
        };
    }

    private int? RetryAfter(string? value)
    {
        double seconds;
        if (value is { Length: <= 10 } && ulong.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out ulong delay))
        {
            seconds = delay;
        }
        else if (DateTimeOffset.TryParseExact(value, "r", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out DateTimeOffset date))
        {
            seconds = Math.Ceiling((date - _time.GetUtcNow()).TotalSeconds);
        }
        else
        {
            return null;
        }

        return (int)Math.Clamp(seconds, 0, MaxRetryAfter);
    }

    private static RakomiOAuthException NoAnswer() => new("No answer arrived from the authorization server.", "oauth/network_error");

    // ── verification ──────────────────────────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// The payload of a token whose signature verifies with a key of the issuer, and the revocation epoch of the key set.
    /// </summary>
    private async Task<(JsonElement Claims, long? Epoch)> VerifiedClaimsAsync(string token, bool accessToken, CancellationToken cancellationToken)
    {
        Jws jws = Jws.Decode(token);
        string? algorithm = Json.Text(jws.Header, "alg");
        if (!SigningKey.IsAllowed(algorithm))
        {
            throw new RakomiTokenException("alg must be RS256, PS256 or ES256.", "token/invalid_algorithm");
        }

        if (jws.Header.TryGetProperty("crit", out _))
        {
            // RFC 7515, section 4.1.11: a critical extension this library does not know must be refused.
            throw new RakomiTokenException("The token has a critical header extension (crit).");
        }

        string kid = Json.Text(jws.Header, "kid") ?? throw new RakomiTokenException("The token names no kid.");
        if (accessToken
            && Json.Text(jws.Header, "typ") is var type
            && !string.Equals(type, "at+jwt", StringComparison.OrdinalIgnoreCase)
            && !string.Equals(type, "application/at+jwt", StringComparison.OrdinalIgnoreCase))
        {
            throw new RakomiTokenException("typ must be at+jwt.", "token/invalid_type");
        }

        (SigningKey key, long? epoch) = await KeyForAsync(kid, cancellationToken).ConfigureAwait(false);
        if (key.Algorithm != algorithm)
        {
            throw new RakomiTokenException("alg differs from the algorithm of the key.", "token/invalid_algorithm");
        }

        return key.Verifies(jws.Input, jws.Signature)
            ? (jws.Payload, epoch)
            : throw new RakomiTokenException("The signature does not verify.", "token/invalid_signature");
    }

    private async Task<JsonElement> VerifyIdTokenAsync(string idToken, string? nonce)
    {
        JsonElement claims;
        try
        {
            (claims, _) = await VerifiedClaimsAsync(idToken, accessToken: false, CancellationToken.None).ConfigureAwait(false);
        }
        catch (RakomiDiscoveryException ex)
        {
            // A RakomiDiscoveryException would say that nothing was sent.
            throw KeysUnavailable(ex);
        }

        CheckIssuer(claims);
        JsonElement? audience = Json.Member(claims, "aud");
        bool ours = Json.Text(claims, "aud") == ClientId;
        if (audience is { ValueKind: JsonValueKind.Array } list && Json.Text(claims, "azp") == ClientId)
        {
            foreach (JsonElement item in list.EnumerateArray())
            {
                ours |= item.ValueKind == JsonValueKind.String && item.GetString() == ClientId;
            }
        }

        if (!ours)
        {
            throw new RakomiTokenException("The ID token is not for this client.", "token/invalid_audience");
        }

        RequireClaims(claims, "sub", "exp", "iat");
        CheckTimes(claims);
        if (nonce is not null && (Json.Text(claims, "nonce") is not string answered || !SameSecret(nonce, answered)))
        {
            throw new RakomiTokenException("The ID token's nonce is not the one kept for this sign-in.", "token/invalid_nonce");
        }

        return claims;
    }

    private void CheckIssuer(JsonElement claims)
    {
        if (Json.Text(claims, "iss") != Issuer)
        {
            throw new RakomiTokenException("The token's iss is not the configured issuer.", "token/invalid_issuer");
        }
    }

    /// <summary>
    /// The client the token was issued to: <c>client_id</c>, else <c>azp</c>; null when it names none. A claim that is there
    /// (even null) is a non-empty string, and two different ones conflict.
    /// </summary>
    private static string? TokenClientId(JsonElement claims)
    {
        string? found = null;
        foreach (string name in new[] { "client_id", "azp" })
        {
            if (!claims.TryGetProperty(name, out _))
            {
                continue;
            }

            string value = Json.Text(claims, name)
                ?? throw new RakomiTokenException("client_id and azp, when present, must be non-empty strings.", "token/missing_claims");
            if (found is not null && found != value)
            {
                throw new RakomiTokenException("client_id and azp name different clients.", "token/client_id_conflict");
            }

            found = value;
        }

        return found;
    }

    private static void RequireClaims(JsonElement claims, params string[] names)
    {
        foreach (string name in names)
        {
            if (Json.Member(claims, name) is null)
            {
                throw new RakomiTokenException($"The token lacks {name}.", "token/missing_claims");
            }
        }
    }

    /// <summary>Checks <c>exp</c>, <c>nbf</c> and <c>iat</c>, and gives <c>iat</c>.</summary>
    private double CheckTimes(JsonElement claims)
    {
        double expires = Time(claims, "exp") ?? 0;
        double issuedAt = Time(claims, "iat") ?? 0;
        double? notBefore = Time(claims, "nbf");
        double now = UnixNow();
        if (now > expires + _clockTolerance)
        {
            throw new RakomiTokenException("The token has expired.", "token/expired");
        }

        return notBefore > now + _clockTolerance || issuedAt > now + _clockTolerance
            ? throw new RakomiTokenException("The token is not valid yet.", "token/not_yet_valid")
            : issuedAt;
    }

    private static double? Time(JsonElement claims, string name)
        => Json.Member(claims, name) is not JsonElement value ? null
            : value.ValueKind == JsonValueKind.Number && value.TryGetDouble(out double seconds) && double.IsFinite(seconds) ? seconds
            : throw new RakomiTokenException(name + " must be a number.");

    // ── metadata and keys ─────────────────────────────────────────────────────────────────────────────────────────

    private async Task<Discovered> CurrentDiscoveryAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Task<Discovered> flight;
        lock (_gate)
        {
            if (_discovery is not null && Age(_discovery.At) < DiscoveryTtl)
            {
                return _discovery;
            }

            if (_discoveryFailure is not null && Age(_discoveryFailure.At) < FailurePause)
            {
                throw _discoveryFailure.Error.Again();
            }

            flight = _discovering ??= Shared(ReadDiscoveryAsync);
        }

        return await flight.WaitAsync(cancellationToken).ConfigureAwait(false);
    }

    private async Task<Discovered> ReadDiscoveryAsync()
    {
        try
        {
            (RakomiDiscoveryResult result, int? keysMaxAge) = await RakomiDiscovery.ReadAsync(Issuer, _http, _timeout, CancellationToken.None).ConfigureAwait(false);
            lock (_gate)
            {
                _discoveryFailure = null;
                return _discovery = new Discovered(result, keysMaxAge, Now());
            }
        }
        catch (RakomiDiscoveryException ex)
        {
            lock (_gate)
            {
                _discoveryFailure = new Failure(ex, Now());
            }

            throw;
        }
        finally
        {
            lock (_gate)
            {
                _discovering = null;
            }
        }
    }

    /// <summary>
    /// The usable key with this kid and the revocation epoch of its set. For an unknown kid the key set is read again, at
    /// most once per 30 seconds; while the last read is a failed one, the kid may be a new key's, and that failure is
    /// thrown.
    /// </summary>
    private async Task<(SigningKey Key, long? Epoch)> KeyForAsync(string kid, CancellationToken cancellationToken)
    {
        KeySet keys = await CurrentKeysAsync(cancellationToken).ConfigureAwait(false);
        SigningKey? key = SigningKey.Find(keys.Set.Keys, kid);
        if (key is null)
        {
            Task<KeySet>? flight;
            lock (_gate)
            {
                keys = _keys!; // another call may have read a newer one
                flight = _readingKeys ?? (KeysReadLately() ? null : StartReadingKeys(keys.Uri));
            }

            if (flight is not null)
            {
                keys = await flight.WaitAsync(cancellationToken).ConfigureAwait(false);
            }

            key = SigningKey.Find(keys.Set.Keys, kid);
        }

        if (key is null)
        {
            lock (_gate)
            {
                throw _keysFailure is null
                    ? new RakomiTokenException("No usable key of the issuer has the token's kid.", "jwks/no_matching_key")
                    : KeysUnavailable(_keysFailure.Error);
            }
        }

        return (key, keys.Epoch);
    }

    private async Task<KeySet> CurrentKeysAsync(CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            if (UsableKeys() is KeySet kept)
            {
                return kept;
            }

            if (KeysFailedJustNow())
            {
                throw KeysUnavailable(_keysFailure!.Error);
            }
        }

        Discovered discovered = await CurrentDiscoveryAsync(cancellationToken).ConfigureAwait(false);
        Task<KeySet> flight;
        lock (_gate)
        {
            if (UsableKeys() is KeySet kept)
            {
                return kept;
            }

            if (_readingKeys is null)
            {
                if ((_keysFailure?.At ?? _keys?.At) is not Moment last || last.Timestamp < discovered.At.Timestamp)
                {
                    // Discovery has read a key set nobody has used yet.
                    KeySet fresh = Keep(discovered.Result.Keys, discovered.KeysMaxAge, discovered.Result.Metadata.JwksUri, discovered.At);
                    if (Age(fresh.At) < fresh.MaxAge)
                    {
                        return fresh;
                    }
                }

                if (KeysFailedJustNow())
                {
                    throw KeysUnavailable(_keysFailure!.Error);
                }
            }

            flight = _readingKeys ?? StartReadingKeys(discovered.Result.Metadata.JwksUri);
        }

        return await flight.WaitAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// The kept key set while its max-age has not passed. One older than 300 seconds is read again in the background, so a
    /// slow issuer never delays a verification. Called with the gate held.
    /// </summary>
    private KeySet? UsableKeys()
    {
        if (_keys is null || Age(_keys.At) >= _keys.MaxAge)
        {
            return null;
        }

        if (Age(_keys.At) >= KeysRefreshAge && _readingKeys is null && !KeysReadLately())
        {
            StartReadingKeys(_keys.Uri).ContinueWith(
                (failed, client) => ((RakomiClient)client!).Warn(
                    failed.Exception!.InnerException!.Message.TrimEnd('.') + "; the keys kept are used until their max-age has passed"),
                this,
                CancellationToken.None,
                TaskContinuationOptions.OnlyOnFaulted,
                TaskScheduler.Default);
        }

        return _keys;
    }

    private bool KeysFailedJustNow() => _keysFailure is not null && Age(_keysFailure.At) < FailurePause;

    private bool KeysReadLately()
        => (_keys is not null && Age(_keys.At) < KeysRefreshInterval) || (_keysFailure is not null && Age(_keysFailure.At) < KeysRefreshInterval);

    /// <summary>Called with the gate held, when no read is under way.</summary>
    private Task<KeySet> StartReadingKeys(Uri uri) => _readingKeys = Shared(() => ReadKeysAsync(uri));

    private async Task<KeySet> ReadKeysAsync(Uri uri)
    {
        try
        {
            (RakomiJsonWebKeySet keys, int? maxAge) = await RakomiDiscovery.ReadKeySetAsync(uri, _http, _timeout).ConfigureAwait(false);
            lock (_gate)
            {
                return Keep(keys, maxAge, uri, Now());
            }
        }
        catch (RakomiDiscoveryException ex)
        {
            lock (_gate)
            {
                _keysFailure = new Failure(ex, Now());
            }

            throw KeysUnavailable(ex);
        }
        finally
        {
            lock (_gate)
            {
                _readingKeys = null;
            }
        }
    }

    /// <summary>Called with the gate held.</summary>
    private KeySet Keep(RakomiJsonWebKeySet keys, int? maxAge, Uri uri, Moment at)
    {
        long? epoch = Json.Member(keys.Document, "revocation_epoch") is { ValueKind: JsonValueKind.Number } value
            && value.TryGetInt64(out long seconds) && seconds > 0 ? seconds : null;
        _keysFailure = null;
        return _keys = new KeySet(keys, epoch, Math.Min(maxAge ?? KeysMaxAge, KeysMaxAge), uri, at);
    }

    private static RakomiTokenException KeysUnavailable(RakomiDiscoveryException ex)
        => new($"The issuer's key set could not be fetched ({ex.Code}).", "jwks/fetch_failed");

    /// <summary>
    /// Starts work several calls wait for. It runs on the thread pool, so the first caller's lock is not held while it
    /// starts, and its failure is observed even when every caller has gone.
    /// </summary>
    private static Task<T> Shared<T>(Func<Task<T>> work)
    {
        Task<T> task = Task.Run(work, CancellationToken.None);
        task.ContinueWith(
            static failed => _ = failed.Exception,
            CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
        return task;
    }

    // ── helpers ───────────────────────────────────────────────────────────────────────────────────────────────────

    private string RequireClientId()
        => ClientId ?? throw new RakomiConfigurationException("This operation needs a ClientId.", "config/missing_client_id");

    private static void CheckRedirectUri(string uri, string name)
    {
        if (RedirectUriShape.Error(uri) is string reason)
        {
            throw new RakomiOAuthException($"{name} {reason}.", "oauth/invalid_request");
        }
    }

    private static string RandomValue() => Base64Url.Encode(RandomNumberGenerator.GetBytes(32));

    private static bool SameSecret(string a, string b)
        => CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(a), Encoding.UTF8.GetBytes(b));

    private static Dictionary<string, string> ParseQuery(string query)
    {
        if (query.AsSpan().ContainsAnyExceptInRange('!', '~'))
        {
            throw new RakomiOAuthException("The callback's query string is malformed.", "oauth/invalid_request");
        }

        Dictionary<string, string> parameters = new(StringComparer.Ordinal);
        foreach (string pair in (query.StartsWith('?') ? query[1..] : query).Split('&'))
        {
            string[] parts = pair.Split('=', 2);
            string name = Form.Decode(parts[0]);
            if (!parameters.TryAdd(name, parts.Length > 1 ? Form.Decode(parts[1]) : string.Empty) && name is "code" or "state" or "iss")
            {
                throw new RakomiOAuthException($"The callback repeats {name}.", "oauth/invalid_request");
            }
        }

        return parameters;
    }

    private readonly record struct Moment(long Timestamp, DateTimeOffset Utc);

    private sealed record Discovered(RakomiDiscoveryResult Result, int? KeysMaxAge, Moment At);

    private sealed record KeySet(RakomiJsonWebKeySet Set, long? Epoch, int MaxAge, Uri Uri, Moment At);

    private sealed record Failure(RakomiDiscoveryException Error, Moment At);

    /// <summary>An answer of the token or revocation endpoint. A body that is not a JSON object is an empty one.</summary>
    private sealed class Answer(int status, string? requestId, string? retryAfter, JsonElement body)
    {
        public int Status { get; } = status;

        public string? RequestId { get; } = requestId;

        public string? RetryAfter { get; } = retryAfter;

        public JsonElement Body { get; } = body;
    }
}
