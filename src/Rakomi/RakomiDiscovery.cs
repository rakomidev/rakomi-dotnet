// SPDX-License-Identifier: MIT
using System;
using System.Buffers;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Unicode;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace Rakomi;

/// <summary>
/// Authorization server metadata discovery (RFC 8414, OpenID Connect Discovery 1.0) for a Rakomi issuer such as
/// <c>https://api.rakomi.com/t/tn_…</c>.
/// </summary>
/// <remarks>
/// Discovery reads the issuer's metadata from the first of <see cref="DiscoveryUris"/> that yields a JSON object: its
/// OAuth 2.0 Authorization Server Metadata (RFC 8414), then its OpenID Connect discovery document. A document that cannot
/// be fetched or read (a failed request, a status other than 200, a redirect, more than 1 MiB, invalid JSON, or JSON
/// that is not an object) moves on to the next URL. A document that is a JSON object (also one that starts as an object
/// and nests more than 64 levels deep or holds an unpaired surrogate escape, even when it is malformed) is checked, and any failed check stops discovery without trying the next URL: its <c>issuer</c> member must equal the issuer discovery was called
/// with, character for character; it must carry the required members; and its known members must have the right type,
/// every endpoint URL being an absolute HTTPS URL without user information. Then discovery fetches the JSON Web Key Set
/// at <c>jwks_uri</c>. Plain HTTP is accepted only for a loopback issuer (<c>localhost</c>, <c>127.0.0.1</c> or
/// <c>[::1]</c>) and, in its documents, only for URLs on such a host. The whole call has one timeout.
/// There is no default issuer: pass the issuer of the environment whose tokens you accept, exactly as its tokens
/// carry it in <c>iss</c>. <c>https://api.rakomi.com</c> on its own is the issuer of the Rakomi platform, not of
/// your tenant, and its keys never verify your tokens.
/// </remarks>
public static class RakomiDiscovery
{
    /// <summary>The timeout of a whole discovery call unless one is given: 10 seconds.</summary>
    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(10);

    internal const int MaxDocumentBytes = 1024 * 1024;

    internal const int MaxShownLength = 80;

    private const string WellKnownPath = "/.well-known/openid-configuration";

    private const string AuthorizationServerWellKnownPath = "/.well-known/oauth-authorization-server";

    private static readonly string[] PrivateKeyMembers = { "d", "p", "q", "dp", "dq", "qi", "oth", "k" };

    private static readonly SearchValues<char> AuthorityEnd = SearchValues.Create("/?#");

    private static readonly string[] LoopbackHosts = { "localhost", "127.0.0.1", "[::1]" };

    private static readonly string[] AuthorizationServerRequiredMembers =
    {
        "issuer", "authorization_endpoint", "token_endpoint", "jwks_uri", "response_types_supported",
    };

    private static readonly string[] OpenIdRequiredMembers =
    {
        "issuer", "authorization_endpoint", "token_endpoint", "jwks_uri", "response_types_supported",
        "subject_types_supported", "id_token_signing_alg_values_supported",
    };

    private static readonly string[] StringArrayMembers =
    {
        "response_types_supported", "subject_types_supported", "id_token_signing_alg_values_supported",
        "scopes_supported", "grant_types_supported", "response_modes_supported",
        "token_endpoint_auth_methods_supported", "code_challenge_methods_supported", "claims_supported",
    };

    private static readonly Lazy<HttpClient> SharedClient = new(() =>
        new HttpClient(new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
        })
        {
            Timeout = System.Threading.Timeout.InfiniteTimeSpan,
        });

    /// <summary>
    /// Discovers the provider metadata and the JSON Web Key Set of <paramref name="issuer"/> with a shared
    /// <see cref="HttpClient"/> that does not follow redirects, and <see cref="DefaultTimeout"/>.
    /// </summary>
    /// <param name="issuer">The issuer, for example <c>https://api.rakomi.com/t/tn_…</c>. It must be an absolute HTTPS URL
    /// (plain HTTP only on <c>localhost</c>, <c>127.0.0.1</c> or <c>[::1]</c>) without user information, query or
    /// fragment, and the document's <c>issuer</c> must equal it exactly.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    /// <exception cref="ArgumentNullException"><paramref name="issuer"/> is null.</exception>
    /// <exception cref="RakomiDiscoveryException">Discovery failed, timed out or a document did not validate.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    public static Task<RakomiDiscoveryResult> DiscoverAsync(Uri issuer, CancellationToken cancellationToken = default)
        => DiscoverAsync(issuer, SharedClient.Value, DefaultTimeout, cancellationToken);

    /// <summary>
    /// Discovers the provider metadata and the JSON Web Key Set of <paramref name="issuer"/> with the given
    /// <see cref="HttpClient"/> and timeout.
    /// </summary>
    /// <param name="issuer">The issuer, for example <c>https://api.rakomi.com/t/tn_…</c>. It must be an absolute HTTPS URL
    /// (plain HTTP only on <c>localhost</c>, <c>127.0.0.1</c> or <c>[::1]</c>) without user information, query or
    /// fragment, and the document's <c>issuer</c> must equal it exactly.</param>
    /// <param name="httpClient">The client the requests go through. Discovery accepts only a 200 response from the URL it
    /// requested: a redirect response is refused, and so is a response the client obtained by following a redirect
    /// (the client has then already contacted the redirect target; its answer is not used). Pass a client that does not
    /// follow redirects.</param>
    /// <param name="timeout">The timeout of the whole call (every request together); must be positive.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    /// <exception cref="ArgumentNullException"><paramref name="issuer"/> or <paramref name="httpClient"/> is null.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="timeout"/> is not positive.</exception>
    /// <exception cref="RakomiDiscoveryException">Discovery failed, timed out or a document did not validate.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    public static async Task<RakomiDiscoveryResult> DiscoverAsync(
        Uri issuer,
        HttpClient httpClient,
        TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(issuer);
        ArgumentNullException.ThrowIfNull(httpClient);
        if (timeout <= TimeSpan.Zero && timeout != System.Threading.Timeout.InfiniteTimeSpan)
        {
            throw new ArgumentOutOfRangeException(nameof(timeout), timeout, "The timeout must be positive.");
        }

        string expectedIssuer = ValidateIssuer(issuer);
        bool loopbackIssuer = IsLoopbackHost(HostOf(expectedIssuer));
        IReadOnlyList<Uri> discoveryUris = DiscoveryUris(issuer);

        using CancellationTokenSource timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutSource.CancelAfter(timeout);

        try
        {
            RakomiProviderMetadata? metadata = null;
            RakomiDiscoveryException? lastError = null;
            for (int i = 0; i < discoveryUris.Count && metadata is null; i++)
            {
                Uri uri = discoveryUris[i];
                string shown = Show(uri.OriginalString);
                byte[] body;
                try
                {
                    body = await GetBodyAsync(httpClient, uri, shown, loopbackIssuer, timeoutSource.Token).ConfigureAwait(false);
                }
                catch (RakomiDiscoveryException ex)
                {
                    // A deadline that passed while the transport answered normally (non-200, oversize, redirect) is
                    // the timeout, never a fall-through to the next URL.
                    timeoutSource.Token.ThrowIfCancellationRequested();
                    if (ex.StatusCode != HttpStatusCode.NotFound)
                    {
                        lastError = ex;
                    }

                    continue;
                }

                JsonDocument? configuration = ParseObject(body, shown, out RakomiDiscoveryException? unreadable);
                if (configuration is null)
                {
                    timeoutSource.Token.ThrowIfCancellationRequested();
                    lastError = unreadable;
                    continue;
                }

                using (configuration)
                {
                    metadata = ParseMetadata(configuration.RootElement, expectedIssuer, openIdConfiguration: i == 1);
                }
            }

            if (metadata is null)
            {
                throw lastError ?? new RakomiDiscoveryException(
                    $"No discovery document was found for {Show(expectedIssuer)}.", HttpStatusCode.NotFound);
            }

            const string jwksShown = "the jwks_uri";
            RakomiJsonWebKeySet keys;
            try
            {
                byte[] jwksBody = await GetBodyAsync(httpClient, metadata.JwksUri, jwksShown, loopbackIssuer, timeoutSource.Token).ConfigureAwait(false);
                using JsonDocument jwks = ParseObject(jwksBody, jwksShown, out RakomiDiscoveryException? jwksUnreadable) ?? throw jwksUnreadable!;
                keys = ParseKeySet(jwks.RootElement);
            }
            catch (RakomiDiscoveryException)
            {
                // A deadline that passed while the jwks_uri answered normally is the timeout, not the key set error.
                timeoutSource.Token.ThrowIfCancellationRequested();
                throw;
            }

            return new RakomiDiscoveryResult(metadata, keys);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            // No InnerException: an exception a handler threw on cancellation can name the jwks_uri host.
            throw new RakomiDiscoveryException($"Discovery of {Show(expectedIssuer)} timed out after {timeout.TotalSeconds:0.###} s.");
        }
        catch (OperationCanceledException)
        {
            // The caller's cancellation, as a new exception: the one a handler threw can carry the URL in its message
            // or inner exception.
            throw new OperationCanceledException(cancellationToken);
        }
    }

    /// <summary>
    /// The discovery document URLs of <paramref name="issuer"/>, in the order discovery tries them: the OAuth 2.0
    /// Authorization Server Metadata URL (RFC 8414, section 3.1), with the well-known segment between the host and
    /// the issuer's path (<c>https://host/.well-known/oauth-authorization-server/t/x</c> for the issuer
    /// <c>https://host/t/x</c>), then the OpenID Connect discovery URL, with the segment appended
    /// (<c>https://host/t/x/.well-known/openid-configuration</c>).
    /// </summary>
    /// <param name="issuer">The issuer: an absolute HTTPS URL (plain HTTP only on <c>localhost</c>, <c>127.0.0.1</c> or
    /// <c>[::1]</c>) without a query, fragment or user information.</param>
    /// <exception cref="ArgumentNullException"><paramref name="issuer"/> is null.</exception>
    /// <exception cref="RakomiDiscoveryException"><paramref name="issuer"/> is not an acceptable issuer.</exception>
    public static IReadOnlyList<Uri> DiscoveryUris(Uri issuer)
    {
        ArgumentNullException.ThrowIfNull(issuer);
        string text = ValidateIssuer(issuer);
        int authorityStart = text.IndexOf("://", StringComparison.Ordinal) + 3;
        int pathStart = text.IndexOf('/', authorityStart);
        string origin = pathStart < 0 ? text : text[..pathStart];
        string path = pathStart < 0 ? string.Empty : text[pathStart..].TrimEnd('/');
        return new[]
        {
            new Uri(origin + AuthorizationServerWellKnownPath + path, UriKind.Absolute),
            new Uri(origin + path + WellKnownPath, UriKind.Absolute),
        };
    }

    private static string ValidateIssuer(Uri issuer)
    {
        string text = issuer.OriginalString;
        if (!issuer.IsAbsoluteUri
            || text.Contains('?', StringComparison.Ordinal)
            || text.Contains('#', StringComparison.Ordinal)
            || !IsAcceptableUrl(text, loopbackIssuer: true))
        {
            throw new RakomiDiscoveryException(
                "The issuer must be an absolute HTTPS URL (plain HTTP only on localhost, 127.0.0.1 or [::1]) without user information, a query or a fragment.");
        }

        return text;
    }

    /// <summary>
    /// The URL rule shared by the issuer and every URL a document publishes, applied to the text as given: no
    /// whitespace or control characters, the scheme <c>https</c> (or <c>http</c> when <paramref name="loopbackIssuer"/>
    /// is true and the URL's own host is a loopback literal), a non-empty authority without user information or a
    /// backslash, a non-empty host, and a text the platform parser accepts as an absolute URL.
    /// </summary>
    internal static bool IsAcceptableUrl(string text, bool loopbackIssuer)
    {
        if (text.Length == 0)
        {
            return false;
        }

        foreach (char c in text)
        {
            if (char.IsWhiteSpace(c) || char.IsControl(c))
            {
                return false;
            }
        }

        bool http;
        if (text.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            http = false;
        }
        else if (text.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
        {
            http = true;
        }
        else
        {
            return false;
        }

        string authority = AuthorityOf(text);
        if (authority.Length == 0 || authority.Contains('@', StringComparison.Ordinal) || authority.Contains('\\', StringComparison.Ordinal))
        {
            return false;
        }

        string host = HostOf(text);
        if (host.Length == 0)
        {
            return false;
        }

        if (http && !(loopbackIssuer && IsLoopbackHost(host)))
        {
            return false;
        }

        return Uri.TryCreate(text, UriKind.Absolute, out _);
    }

    /// <summary>The text after <c>://</c> up to the first <c>/</c>, <c>?</c> or <c>#</c>.</summary>
    private static string AuthorityOf(string url)
    {
        int start = url.IndexOf("://", StringComparison.Ordinal);
        if (start < 0)
        {
            return string.Empty;
        }

        string rest = url[(start + 3)..];
        int end = rest.AsSpan().IndexOfAny(AuthorityEnd);
        return end < 0 ? rest : rest[..end];
    }

    /// <summary>The authority of <paramref name="url"/> without a trailing <c>:digits</c> port.</summary>
    private static string HostOf(string url)
    {
        string authority = AuthorityOf(url);
        int colon = authority.LastIndexOf(':');
        if (colon >= 0 && colon < authority.Length - 1)
        {
            bool digits = true;
            for (int i = colon + 1; i < authority.Length; i++)
            {
                digits &= authority[i] is >= '0' and <= '9';
            }

            if (digits)
            {
                return authority[..colon];
            }
        }

        return authority;
    }

    private static bool IsLoopbackHost(string host)
    {
        foreach (string loopback in LoopbackHosts)
        {
            if (string.Equals(host, loopback, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// A value for an error message: user information removed, cut to <see cref="MaxShownLength"/> characters with
    /// <c>…</c> appended when longer, quoted and escaped.
    /// </summary>
    internal static string Show(string value)
    {
        int schemeEnd = value.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd >= 0)
        {
            string authority = AuthorityOf(value);
            int at = authority.LastIndexOf('@');
            if (at >= 0)
            {
                int authorityStart = schemeEnd + 3;
                value = value[..authorityStart] + value[(authorityStart + at + 1)..];
            }
        }

        StringBuilder shown = new("\"");
        int count = 0;
        foreach (Rune rune in value.EnumerateRunes())
        {
            if (count == MaxShownLength)
            {
                shown.Append('…');
                break;
            }

            AppendEscaped(shown, rune);
            count++;
        }

        return shown.Append('"').ToString();
    }

    /// <summary>
    /// Appends <paramref name="rune"/> as a JSON string would hold it, escaping a quote, a backslash and every
    /// character of the Unicode categories Cc, Cf, Zl, Zp, Cn and Co (DEL, C1 controls, NEL, bidirectional controls,
    /// U+2028, U+2029, code points unassigned in the runtime's Unicode tables, private use characters).
    /// A lone surrogate never gets here: <see cref="string.EnumerateRunes"/> gives U+FFFD for it.
    /// </summary>
    private static void AppendEscaped(StringBuilder shown, Rune rune)
    {
        switch (rune.Value)
        {
            case '"':
                shown.Append("\\\"");
                return;
            case '\\':
                shown.Append("\\\\");
                return;
            case '\n':
                shown.Append("\\n");
                return;
            case '\r':
                shown.Append("\\r");
                return;
            case '\t':
                shown.Append("\\t");
                return;
        }

        switch (Rune.GetUnicodeCategory(rune))
        {
            case UnicodeCategory.Control:
            case UnicodeCategory.Format:
            case UnicodeCategory.LineSeparator:
            case UnicodeCategory.ParagraphSeparator:
            case UnicodeCategory.OtherNotAssigned:
            case UnicodeCategory.PrivateUse:
                Span<char> units = stackalloc char[2];
                int length = rune.EncodeToUtf16(units);
                for (int i = 0; i < length; i++)
                {
                    shown.Append("\\u").Append(((int)units[i]).ToString("X4", CultureInfo.InvariantCulture));
                }

                return;
            default:
                shown.Append(rune.ToString());
                return;
        }
    }

    /// <summary>
    /// Fetches <paramref name="uri"/>. A failed request or read never carries the exception the client or its handler
    /// threw, whose message can name the URL, its host or its authority; the message names the
    /// <see cref="HttpRequestError"/> of an <see cref="HttpRequestException"/> instead. Cancellation passes through, and
    /// any failure once <paramref name="cancellationToken"/> is cancelled (a handler or stream that throws something
    /// else when aborted) is cancellation too, so it ends as the caller's cancellation or the timeout. Fatal exceptions
    /// are not caught.
    /// </summary>
    private static async Task<byte[]> GetBodyAsync(HttpClient httpClient, Uri uri, string shown, bool loopbackIssuer, CancellationToken cancellationToken)
    {
        if (!IsAcceptableUrl(uri.OriginalString, loopbackIssuer))
        {
            throw new RakomiDiscoveryException($"Refusing to request {shown}: it is not an acceptable HTTPS URL.");
        }

        using HttpRequestMessage request = new(HttpMethod.Get, uri);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

        HttpResponseMessage response;
        try
        {
            response = await httpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException && !IsFatal(ex))
        {
            cancellationToken.ThrowIfCancellationRequested();
            throw RequestFailed(shown, ex);
        }

        using (response)
        {
            Uri? finalUri = response.RequestMessage?.RequestUri;
            if (finalUri is not null && !string.Equals(finalUri.AbsoluteUri, uri.AbsoluteUri, StringComparison.Ordinal))
            {
                throw new RakomiDiscoveryException($"The request to {shown} was redirected; redirects are refused.");
            }

            if (response.StatusCode != HttpStatusCode.OK)
            {
                throw new RakomiDiscoveryException(
                    $"{shown} answered with HTTP {(int)response.StatusCode}, not 200.",
                    response.StatusCode);
            }

            if (response.Content.Headers.ContentLength > MaxDocumentBytes)
            {
                throw new RakomiDiscoveryException($"The document at {shown} is larger than {MaxDocumentBytes} bytes.");
            }

            try
            {
                return await ReadBoundedAsync(response.Content, shown, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException and not RakomiDiscoveryException && !IsFatal(ex))
            {
                cancellationToken.ThrowIfCancellationRequested();
                throw RequestFailed(shown, ex);
            }
        }
    }

    /// <summary>An exception no request failure may swallow: the process is out of memory or corrupted.</summary>
    private static bool IsFatal(Exception ex) => ex is OutOfMemoryException or AccessViolationException;

    /// <summary>
    /// The error for a request that failed with <paramref name="cause"/>, which it does not carry: only the
    /// <see cref="HttpRequestError"/> of an <see cref="HttpRequestException"/> is named.
    /// </summary>
    private static RakomiDiscoveryException RequestFailed(string shown, Exception cause)
        => new(cause is HttpRequestException http
            ? $"The request to {shown} failed ({http.HttpRequestError})."
            : $"The request to {shown} failed.");

    /// <summary>
    /// Parses a fetched body whose root must be a JSON object. A body that cannot be read as one (not UTF-8, not JSON,
    /// a root that is not an object) gives null and the reason in <paramref name="unreadable"/>. A body that starts
    /// as an object and that <see cref="Refusal"/> refuses was received as an object, so it throws, malformed or not:
    /// discovery stops.
    /// </summary>
    private static JsonDocument? ParseObject(byte[] body, string shown, out RakomiDiscoveryException? unreadable)
    {
        unreadable = null;
        if (!Utf8.IsValid(body))
        {
            unreadable = new RakomiDiscoveryException($"The document at {shown} is not valid UTF-8.");
            return null;
        }

        ReadOnlySpan<byte> text = body.AsSpan().TrimStart(" \t\r\n"u8);
        bool startsAsObject = !text.IsEmpty && text[0] == (byte)'{';
        string? refusal = Refusal(text);
        if (refusal is not null)
        {
            // A body that starts as an object was received as one: it stops discovery, malformed or not.
            if (startsAsObject)
            {
                throw new RakomiDiscoveryException($"The document at {shown} is a JSON object {refusal}.");
            }

            unreadable = new RakomiDiscoveryException($"The document at {shown} is not valid JSON.");
            return null;
        }

        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(body);
        }
        catch (JsonException ex)
        {
            // The parser's message quotes the document, so only the position is kept.
            unreadable = new RakomiDiscoveryException(
                $"The document at {shown} is not valid JSON (line {ex.LineNumber + 1}, byte {ex.BytePositionInLine + 1}).");
            return null;
        }

        if (document.RootElement.ValueKind != JsonValueKind.Object)
        {
            document.Dispose();
            unreadable = new RakomiDiscoveryException($"The document at {shown} is not a JSON object.");
            return null;
        }

        return document;
    }

    /// <summary>
    /// Scans a body before parsing, so the answer does not depend on how far it is valid JSON. Gives why the parser
    /// would refuse it although it may start as an object, or null: it opens more arrays and objects inside one another
    /// than <see cref="JsonDocument.Parse(ReadOnlyMemory{byte}, JsonDocumentOptions)"/> allows by default (64 levels),
    /// counting the brackets outside strings; or a string holds a <c>\u</c> escape of a UTF-16 surrogate that is not
    /// half of a pair, which the parser accepts but no member name or string value can be read from.
    /// </summary>
    private static string? Refusal(ReadOnlySpan<byte> body)
    {
        const int maxDepth = 64; // JsonDocument.Parse with default options
        int depth = 0;
        bool inString = false;
        int i = 0;
        while (i < body.Length)
        {
            byte b = body[i];
            if (inString)
            {
                if (b == (byte)'"')
                {
                    inString = false;
                }
                else if (b == (byte)'\\' && i + 1 < body.Length && body[i + 1] == (byte)'u' && Utf16Unit(body, i + 2) is int first)
                {
                    i += 6;
                    if (char.IsHighSurrogate((char)first))
                    {
                        bool paired = i + 1 < body.Length && body[i] == (byte)'\\' && body[i + 1] == (byte)'u'
                            && Utf16Unit(body, i + 2) is int second && char.IsLowSurrogate((char)second);
                        if (!paired)
                        {
                            return "holding an unpaired surrogate escape";
                        }

                        i += 6;
                    }
                    else if (char.IsLowSurrogate((char)first))
                    {
                        return "holding an unpaired surrogate escape";
                    }

                    continue;
                }
                else if (b == (byte)'\\')
                {
                    i++;
                }
            }
            else if (b == (byte)'"')
            {
                inString = true;
            }
            else if (b is (byte)'{' or (byte)'[')
            {
                if (++depth > maxDepth)
                {
                    return "nested too deeply";
                }
            }
            else if (b is (byte)'}' or (byte)']')
            {
                depth = Math.Max(0, depth - 1);
            }

            i++;
        }

        return null;
    }

    /// <summary>The UTF-16 code unit of the four hex digits at <paramref name="at"/>, or null.</summary>
    private static int? Utf16Unit(ReadOnlySpan<byte> body, int at)
        => at + 4 <= body.Length && ushort.TryParse(body.Slice(at, 4), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out ushort unit)
            ? unit
            : null;

    private static async Task<byte[]> ReadBoundedAsync(HttpContent content, string shown, CancellationToken cancellationToken)
    {
        Stream stream = await content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        await using (stream.ConfigureAwait(false))
        {
            using MemoryStream buffer = new();
            byte[] chunk = new byte[16 * 1024];
            int read;
            while ((read = await stream.ReadAsync(chunk, cancellationToken).ConfigureAwait(false)) > 0)
            {
                if (buffer.Length + read > MaxDocumentBytes)
                {
                    throw new RakomiDiscoveryException($"The document at {shown} is larger than {MaxDocumentBytes} bytes.");
                }

                buffer.Write(chunk, 0, read);
            }

            return buffer.ToArray();
        }
    }

    internal static RakomiProviderMetadata ParseMetadata(JsonElement root, string expectedIssuer, bool openIdConfiguration = true)
    {
        if (root.ValueKind != JsonValueKind.Object)
        {
            throw new RakomiDiscoveryException("The provider metadata is not a JSON object.");
        }

        // The issuer first: a document of another issuer is refused before anything else is looked at.
        if (!root.TryGetProperty("issuer", out JsonElement issuerElement))
        {
            throw new RakomiDiscoveryException($"The required member {Show("issuer")} is missing.");
        }

        if (issuerElement.ValueKind != JsonValueKind.String)
        {
            throw new RakomiDiscoveryException($"The member {Show("issuer")} is not a string.");
        }

        string issuer = issuerElement.GetString()!;
        if (!string.Equals(issuer, expectedIssuer, StringComparison.Ordinal))
        {
            throw new RakomiDiscoveryException(
                $"The provider metadata names the issuer {Show(issuer)}, not the expected {Show(expectedIssuer)}.");
        }

        bool loopbackIssuer = IsLoopbackHost(HostOf(expectedIssuer));

        foreach (string name in openIdConfiguration ? OpenIdRequiredMembers : AuthorizationServerRequiredMembers)
        {
            if (!root.TryGetProperty(name, out JsonElement value))
            {
                throw new RakomiDiscoveryException($"The required member {Show(name)} is missing.");
            }

            if ((value.ValueKind == JsonValueKind.String && value.GetString()!.Length == 0)
                || (value.ValueKind == JsonValueKind.Array && value.GetArrayLength() == 0))
            {
                throw new RakomiDiscoveryException($"The required member {Show(name)} is empty.");
            }
        }

        foreach (JsonProperty member in root.EnumerateObject())
        {
            string name = member.Name;
            if (name == "jwks_uri" || name.EndsWith("_endpoint", StringComparison.Ordinal))
            {
                if (member.Value.ValueKind != JsonValueKind.String)
                {
                    throw new RakomiDiscoveryException($"The member {Show(name)} is not a string.");
                }

                if (!IsAcceptableUrl(member.Value.GetString()!, loopbackIssuer))
                {
                    throw new RakomiDiscoveryException(
                        $"The member {Show(name)} is not an absolute HTTPS URL without user information.");
                }
            }
            else if (Array.IndexOf(StringArrayMembers, name) >= 0)
            {
                if (member.Value.ValueKind != JsonValueKind.Array)
                {
                    throw new RakomiDiscoveryException($"The member {Show(name)} is not an array.");
                }

                foreach (JsonElement item in member.Value.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.String)
                    {
                        throw new RakomiDiscoveryException($"The member {Show(name)} holds a value that is not a string.");
                    }
                }
            }
        }

        return new RakomiProviderMetadata
        {
            Issuer = issuer,
            AuthorizationEndpoint = Url(root, "authorization_endpoint")!,
            TokenEndpoint = Url(root, "token_endpoint")!,
            JwksUri = Url(root, "jwks_uri")!,
            UserInfoEndpoint = Url(root, "userinfo_endpoint"),
            RevocationEndpoint = Url(root, "revocation_endpoint"),
            EndSessionEndpoint = Url(root, "end_session_endpoint"),
            DeviceAuthorizationEndpoint = Url(root, "device_authorization_endpoint"),
            ResponseTypesSupported = Strings(root, "response_types_supported"),
            SubjectTypesSupported = Strings(root, "subject_types_supported"),
            IdTokenSigningAlgValuesSupported = Strings(root, "id_token_signing_alg_values_supported"),
            ScopesSupported = Strings(root, "scopes_supported"),
            GrantTypesSupported = Strings(root, "grant_types_supported"),
            CodeChallengeMethodsSupported = Strings(root, "code_challenge_methods_supported"),
            TokenEndpointAuthMethodsSupported = Strings(root, "token_endpoint_auth_methods_supported"),
            Document = root.Clone(),
        };
    }

    /// <summary>A URL member already checked by <see cref="ParseMetadata"/>; null when absent.</summary>
    private static Uri? Url(JsonElement obj, string name)
        => obj.TryGetProperty(name, out JsonElement value) ? new Uri(value.GetString()!, UriKind.Absolute) : null;

    /// <summary>A string array member already checked by <see cref="ParseMetadata"/>; empty when absent.</summary>
    private static IReadOnlyList<string> Strings(JsonElement obj, string name)
    {
        if (!obj.TryGetProperty(name, out JsonElement value))
        {
            return Array.Empty<string>();
        }

        List<string> values = new(value.GetArrayLength());
        foreach (JsonElement item in value.EnumerateArray())
        {
            values.Add(item.GetString()!);
        }

        return values;
    }

    internal static RakomiJsonWebKeySet ParseKeySet(JsonElement root)
    {
        if (root.ValueKind != JsonValueKind.Object
            || !root.TryGetProperty("keys", out JsonElement keysElement)
            || keysElement.ValueKind != JsonValueKind.Array)
        {
            throw new RakomiDiscoveryException("The JSON Web Key Set has no 'keys' array.");
        }

        List<RakomiJsonWebKey> keys = new();
        foreach (JsonElement key in keysElement.EnumerateArray())
        {
            if (key.ValueKind != JsonValueKind.Object)
            {
                throw new RakomiDiscoveryException("A member of the JSON Web Key Set is not a JSON object.");
            }

            foreach (string member in PrivateKeyMembers)
            {
                if (key.TryGetProperty(member, out _))
                {
                    throw new RakomiDiscoveryException($"A key of the JSON Web Key Set carries the private member '{member}'.");
                }
            }

            keys.Add(new RakomiJsonWebKey
            {
                KeyType = RequiredString(key, "kty"),
                KeyId = OptionalString(key, "kid"),
                Use = OptionalString(key, "use"),
                Algorithm = OptionalString(key, "alg"),
                Modulus = OptionalString(key, "n"),
                Exponent = OptionalString(key, "e"),
                Curve = OptionalString(key, "crv"),
                X = OptionalString(key, "x"),
                Y = OptionalString(key, "y"),
                Json = key.Clone(),
            });
        }

        if (keys.Count == 0)
        {
            throw new RakomiDiscoveryException("The JSON Web Key Set has no keys.");
        }

        return new RakomiJsonWebKeySet { Keys = keys, Document = root.Clone() };
    }

    private static string RequiredString(JsonElement obj, string name)
        => OptionalString(obj, name) ?? throw new RakomiDiscoveryException($"The required member '{name}' is missing or empty.");

    private static string? OptionalString(JsonElement obj, string name)
    {
        if (!obj.TryGetProperty(name, out JsonElement value) || value.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        if (value.ValueKind != JsonValueKind.String)
        {
            throw new RakomiDiscoveryException($"The member '{name}' is not a string.");
        }

        string text = value.GetString()!;
        return text.Length == 0 ? null : text;
    }
}
