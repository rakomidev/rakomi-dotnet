// SPDX-License-Identifier: MIT
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace Rakomi.Tests;

/// <summary>
/// Runs the shared conformance vectors of the Rakomi server-side SDKs (<c>conformance/v1</c>, synced from their source;
/// never edited here) against <see cref="RakomiClient"/>. Every file of the manifest must name an operation this runner
/// knows, or the run fails.
/// </summary>
public sealed class ConformanceTests
{
    /// <summary>The copy beside the test assembly: in CI a source path is mapped to one that does not exist.</summary>
    internal static string Root() => Path.Combine(AppContext.BaseDirectory, "conformance", "v1");

    internal static JsonElement Read(string path)
    {
        using JsonDocument document = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(Root(), path)));
        return document.RootElement.Clone();
    }

    private static string[] Manifest()
        => Read("manifest.json").GetProperty("files").EnumerateArray().Select(f => f.GetString()!).ToArray();

    public static TheoryData<string> Vectors() => new(Manifest());

    [Fact]
    public void Every_vector_file_is_in_the_manifest()
    {
        string root = Root();
        string[] found = Directory.GetDirectories(root)
            .SelectMany(d => Directory.GetFiles(d, "*.json"))
            .Select(f => Path.GetRelativePath(root, f).Replace('\\', '/'))
            .Order(StringComparer.Ordinal).ToArray();
        Assert.NotEmpty(found);
        Assert.Equal(Manifest().Order(StringComparer.Ordinal), found);
    }

    [Theory]
    [MemberData(nameof(Vectors))]
    public async Task Vector(string file)
    {
        JsonElement vector = Read(file);
        FakeTime time = new(vector.GetProperty("now").GetInt64());
        JsonElement[] fixture = vector.TryGetProperty("discovery", out JsonElement discovery)
            ? Read(discovery.GetString()!).GetProperty("exchanges").EnumerateArray().ToArray()
            : Array.Empty<JsonElement>();
        using VectorHandler handler = new(fixture, vector.GetProperty("exchanges").EnumerateArray(), time);
        using HttpClient http = new(handler);
        JsonElement config = vector.GetProperty("config");
        JsonElement expect = vector.GetProperty("expect");

        Dictionary<string, object?>? result = null;
        RakomiException? error = null;
        try
        {
            RakomiClientOptions options = new()
            {
                Issuer = Text(config, "issuer"),
                ClientId = Text(config, "client_id"),
                ClientSecret = Text(config, "client_secret"),
                ClientAuthMethod = Text(config, "client_auth_method"),
                HttpClient = http,
                TimeProvider = time,
                OnWarning = _ => { }, // some vectors provoke the warning of a failed revocation on purpose
            };
            if (config.TryGetProperty("clock_tolerance", out JsonElement tolerance))
            {
                options.ClockTolerance = TimeSpan.FromSeconds(tolerance.GetDouble());
            }

            result = await Operate(new RakomiClient(options), vector.GetProperty("operation").GetString()!, vector.GetProperty("input"));
        }
        catch (RakomiException ex)
        {
            error = ex;
        }

        Assert.Empty(handler.Failures);
        Assert.Empty(handler.Leftover);
        if (expect.TryGetProperty("error", out JsonElement expectedError))
        {
            Assert.True(error is not null, "expected " + expectedError.GetProperty("code") + ", got a result");
            CheckError(expectedError, error);
            return;
        }

        Assert.True(error is null, $"unexpected {error?.Code}: {error?.Message}");
        if (expect.TryGetProperty("result", out JsonElement expectedResult))
        {
            foreach (JsonProperty field in expectedResult.EnumerateObject())
            {
                CheckValue(field.Name, field.Value, result!.GetValueOrDefault(field.Name), result!);
            }
        }

        if (expect.TryGetProperty("url", out JsonElement expectedUrl))
        {
            CheckUrl(expectedUrl, result!);
        }
    }

    private static string? Text(JsonElement obj, string name)
        => obj.TryGetProperty(name, out JsonElement value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static async Task<Dictionary<string, object?>> Operate(RakomiClient client, string operation, JsonElement input)
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        switch (operation)
        {
            case "new_client":
                return new();
            case "discover":
                RakomiDiscoveryResult found = await client.DiscoverAsync(ct);
                return found.Metadata.Document.EnumerateObject().ToDictionary(p => p.Name, p => (object?)p.Value);
            case "build_authorization_request":
                Dictionary<string, string>? extra = input.TryGetProperty("extra", out JsonElement e)
                    ? e.EnumerateObject().ToDictionary(p => p.Name, p => p.Value.ToString())
                    : null;
                RakomiAuthorizationRequest request = await client.BuildAuthorizationRequestAsync(
                    Text(input, "redirect_uri")!, Text(input, "scope") ?? RakomiClient.DefaultScope, extra, ct);
                return new()
                {
                    ["url"] = request.Url.OriginalString, ["state"] = request.State, ["nonce"] = request.Nonce, ["code_verifier"] = request.CodeVerifier,
                };
            case "validate_callback":
                JsonElement query = input.GetProperty("query");
                string text = query.ValueKind == JsonValueKind.String
                    ? query.GetString()!
                    : string.Join('&', query.EnumerateObject().Select(p => WebUtility.UrlEncode(p.Name) + "=" + WebUtility.UrlEncode(p.Value.GetString())));
                return new() { ["code"] = await client.ValidateCallbackAsync(text, Text(input, "expected_state"), ct) };
            case "exchange_code":
                return Tokens(await client.ExchangeCodeAsync(
                    Text(input, "code")!, Text(input, "code_verifier")!, Text(input, "redirect_uri")!, Text(input, "nonce"), ct));
            case "refresh_token":
                return Tokens(await client.RefreshTokenAsync(Text(input, "refresh_token")!, Text(input, "scope"), ct));
            case "revoke_token":
                await (input.TryGetProperty("token_type_hint", out _)
                    ? client.RevokeTokenAsync(Text(input, "token")!, Text(input, "token_type_hint"), ct)
                    : client.RevokeTokenAsync(Text(input, "token")!, cancellationToken: ct));
                return new();
            case "build_end_session_url":
                RakomiEndSessionRequest logout = await client.BuildEndSessionUrlAsync(
                    Text(input, "id_token_hint"), Text(input, "post_logout_redirect_uri"), Text(input, "state"), Text(input, "ui_locales"), ct);
                return new() { ["url"] = logout.Url.OriginalString, ["state"] = logout.State };
            case "verify_access_token":
                RakomiVerifiedAccessToken token = await client.VerifyAccessTokenAsync(
                    Text(input, "token")!, Text(input, "audience"), Text(input, "required_tenant_id"), Text(input, "required_client_id"), ct);
                return new()
                {
                    ["claims"] = token.Claims, ["client_id"] = token.ClientId, ["user_id"] = token.UserId, ["is_m2m"] = token.IsM2M,
                };
            default:
                throw new InvalidOperationException("unknown operation " + operation);
        }
    }

    private static Dictionary<string, object?> Tokens(RakomiTokenSet tokens) => new()
    {
        ["access_token"] = tokens.AccessToken,
        ["token_type"] = tokens.TokenType,
        ["expires_in"] = tokens.ExpiresIn,
        ["refresh_token"] = tokens.RefreshToken,
        ["id_token"] = tokens.IdToken,
        ["scope"] = tokens.Scope,
        ["id_token_claims"] = tokens.IdTokenClaims,
    };

    private static void CheckError(JsonElement expected, RakomiException error)
    {
        Dictionary<string, object?> actual = new()
        {
            ["code"] = error.Code,
            ["status"] = error.Status,
            ["error"] = error.Error,
            ["error_description"] = error.ErrorDescription,
            ["request_id"] = error.RequestId,
            ["retry_after_seconds"] = error.RetryAfterSeconds,
        };
        foreach (JsonProperty field in expected.EnumerateObject())
        {
            if (field.Name == "message_excludes")
            {
                foreach (JsonElement secret in field.Value.EnumerateArray())
                {
                    Assert.DoesNotContain(secret.GetString()!, error.ToString(), StringComparison.Ordinal);
                }

                continue;
            }

            Assert.True(actual.ContainsKey(field.Name), field.Name);
            CheckValue(field.Name + " (" + error.Message + ")", field.Value, actual[field.Name], actual);
        }
    }

    private static string? Shown(object? value) => value switch
    {
        null => null,
        JsonElement { ValueKind: JsonValueKind.Null or JsonValueKind.Undefined } => null,
        JsonElement element => element.ValueKind == JsonValueKind.String ? element.GetString() : JsonSerializer.Serialize(element),
        bool flag => flag ? "true" : "false",
        _ => Convert.ToString(value, CultureInfo.InvariantCulture),
    };

    private static void CheckValue(string label, JsonElement matcher, object? value, Dictionary<string, object?> result)
    {
        if (matcher.ValueKind != JsonValueKind.Object)
        {
            Assert.True(Shown(matcher) == Shown(value), $"{label}: expected {matcher}, got {Shown(value)}");
            return;
        }

        JsonProperty[] members = matcher.EnumerateObject().ToArray();
        if (members.Length != 1 || !members[0].Name.StartsWith('$'))
        {
            JsonElement actual = Assert.IsType<JsonElement>(value);
            foreach (JsonProperty member in members)
            {
                CheckValue(label + "." + member.Name, member.Value, actual.TryGetProperty(member.Name, out JsonElement v) ? v : null, result);
            }

            return;
        }

        JsonElement argument = members[0].Value;
        switch (members[0].Name)
        {
            case "$pattern":
                Assert.Matches(new Regex(argument.GetString()!), Shown(value) ?? string.Empty);
                break;
            case "$s256":
                string hash = Convert.ToBase64String(SHA256.HashData(Encoding.ASCII.GetBytes((string)result[argument.GetString()!]!)));
                Assert.Equal(hash.TrimEnd('=').Replace('+', '-').Replace('/', '_'), Shown(value));
                break;
            case "$result":
                Assert.Equal(Shown(result[argument.GetString()!]), Shown(value));
                break;
            case "$absent":
                Assert.Null(Shown(value));
                break;
            default:
                Assert.Fail(label + ": unknown matcher " + members[0].Name);
                break;
        }
    }

    private static void CheckUrl(JsonElement expected, Dictionary<string, object?> result)
    {
        string[] parts = ((string)result["url"]!).Split('?', 2);
        Assert.Equal(expected.GetProperty("base").GetString(), parts[0]);
        List<KeyValuePair<string, string>> sent = VectorHandler.Form(parts.Length > 1 ? parts[1] : string.Empty);
        JsonElement parameters = expected.GetProperty("params");
        if (expected.TryGetProperty("params_exact", out JsonElement exact) && exact.GetBoolean())
        {
            Assert.Equal(
                parameters.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal),
                sent.Select(p => p.Key).Order(StringComparer.Ordinal));
        }

        foreach (JsonProperty parameter in parameters.EnumerateObject())
        {
            string? value = sent.Where(p => p.Key == parameter.Name).Select(p => p.Value).FirstOrDefault();
            CheckValue("url " + parameter.Name, parameter.Value, value, result);
        }
    }
}

/// <summary>A clock the test moves. Its timestamps (the monotonic clock) are the real ones.</summary>
internal sealed class FakeTime : TimeProvider
{
    private DateTimeOffset _now;

    public FakeTime(long seconds) => _now = DateTimeOffset.FromUnixTimeSeconds(seconds);

    public void Advance(double seconds) => _now = _now.AddSeconds(seconds);

    public override DateTimeOffset GetUtcNow() => _now;
}

/// <summary>
/// Answers from a vector: the requests of its discovery fixture any number of times, every other request with the next
/// scripted exchange after checking it.
/// </summary>
internal sealed class VectorHandler : HttpMessageHandler
{
    private readonly JsonElement[] _fixture;
    private readonly Queue<JsonElement> _exchanges;
    private readonly FakeTime _time;

    public VectorHandler(JsonElement[] fixture, IEnumerable<JsonElement> exchanges, FakeTime time)
    {
        _fixture = fixture;
        _exchanges = new(exchanges);
        _time = time;
    }

    public List<string> Failures { get; } = new();

    public IEnumerable<string> Leftover => _exchanges.Select(e => e.GetProperty("request").GetProperty("url").GetString()!);

    public static List<KeyValuePair<string, string>> Form(string body)
        => body.Split('&', StringSplitOptions.RemoveEmptyEntries)
            .Select(pair => pair.Split('=', 2))
            .Select(p => KeyValuePair.Create(WebUtility.UrlDecode(p[0]), p.Length > 1 ? WebUtility.UrlDecode(p[1]) : string.Empty))
            .ToList();

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        string url = request.RequestUri!.OriginalString;
        string body = request.Content is null ? string.Empty : await request.Content.ReadAsStringAsync(cancellationToken);
        foreach (JsonElement served in _fixture)
        {
            if (Matches(served.GetProperty("request"), request, url))
            {
                return Answer(served.GetProperty("response"), request);
            }
        }

        if (!_exchanges.TryDequeue(out JsonElement exchange))
        {
            throw Failure("unexpected request " + request.Method + " " + url);
        }

        Check(exchange.GetProperty("request"), request, url, Form(body));
        return Answer(exchange.GetProperty("response"), request);
    }

    private static bool Matches(JsonElement expected, HttpRequestMessage request, string url)
        => expected.GetProperty("method").GetString() == request.Method.Method && expected.GetProperty("url").GetString() == url;

    private IOException Failure(string message)
    {
        Failures.Add(message);
        return new IOException(message);
    }

    private void Check(JsonElement expected, HttpRequestMessage request, string url, List<KeyValuePair<string, string>> form)
    {
        if (!Matches(expected, request, url))
        {
            throw Failure($"expected {expected.GetProperty("url")}, got {request.Method} {url}");
        }

        string? Header(string name)
            => request.Headers.TryGetValues(name, out IEnumerable<string>? values)
                || request.Content?.Headers.TryGetValues(name, out values) == true ? string.Join(", ", values!) : null;

        foreach (JsonProperty header in Members(expected, "headers"))
        {
            if (Header(header.Name) != header.Value.GetString())
            {
                throw Failure("header " + header.Name + " differs");
            }
        }

        foreach (string? name in Names(expected, "headers_absent"))
        {
            if (Header(name!) is not null)
            {
                throw Failure("header " + name + " must be absent");
            }
        }

        foreach (JsonProperty field in Members(expected, "form"))
        {
            string[] values = form.Where(p => p.Key == field.Name).Select(p => p.Value).ToArray();
            if (values.Length != 1 || values[0] != field.Value.GetString())
            {
                throw Failure("form " + field.Name + " differs");
            }
        }

        foreach (string? name in Names(expected, "form_absent"))
        {
            if (form.Any(p => p.Key == name))
            {
                throw Failure("form " + name + " must be absent");
            }
        }
    }

    private static IEnumerable<JsonProperty> Members(JsonElement obj, string name)
        => obj.TryGetProperty(name, out JsonElement value) ? value.EnumerateObject() : Enumerable.Empty<JsonProperty>();

    private static IEnumerable<string?> Names(JsonElement obj, string name)
        => obj.TryGetProperty(name, out JsonElement value) ? value.EnumerateArray().Select(v => v.GetString()) : Enumerable.Empty<string?>();

    private HttpResponseMessage Answer(JsonElement response, HttpRequestMessage request)
    {
        if (response.TryGetProperty("delay_seconds", out JsonElement delay))
        {
            _time.Advance(delay.GetDouble());
        }

        if (response.TryGetProperty("not_sent", out _))
        {
            throw new RakomiRequestNotSentException();
        }

        if (response.TryGetProperty("network_error", out _))
        {
            throw new IOException("no answer");
        }

        string body = !response.TryGetProperty("body", out JsonElement content) ? string.Empty
            : content.ValueKind == JsonValueKind.String ? content.GetString()! : content.GetRawText();
        HttpResponseMessage answer = new((HttpStatusCode)response.GetProperty("status").GetInt32())
        {
            RequestMessage = request,
            Content = new ByteArrayContent(Encoding.UTF8.GetBytes(body)),
        };
        foreach (JsonProperty header in Members(response, "headers"))
        {
            if (!answer.Headers.TryAddWithoutValidation(header.Name, header.Value.GetString()))
            {
                answer.Content.Headers.TryAddWithoutValidation(header.Name, header.Value.GetString());
            }
        }

        return answer;
    }
}
