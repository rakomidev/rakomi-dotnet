// SPDX-License-Identifier: MIT
using System;
using System.Net;
using System.Net.Http;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace Rakomi.Tests;

public sealed class RakomiDiscoveryTests
{
    private const string Issuer = "https://api.rakomi.com/t/tn_0123456789abcdef0123456789abcdef";
    private const string ConfigUrl = Issuer + "/.well-known/openid-configuration";
    private const string MetadataUrl = "https://api.rakomi.com/.well-known/oauth-authorization-server/t/tn_0123456789abcdef0123456789abcdef";
    private const string JwksUrl = Issuer + "/.well-known/jwks.json";

    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(5);

    private static JsonObject Configuration() => new()
    {
        ["issuer"] = Issuer,
        ["authorization_endpoint"] = "https://accounts.rakomi.com/authorize",
        ["token_endpoint"] = "https://api.rakomi.com/oauth/token",
        ["userinfo_endpoint"] = "https://api.rakomi.com/oauth/userinfo",
        ["jwks_uri"] = JwksUrl,
        ["response_types_supported"] = new JsonArray("code"),
        ["subject_types_supported"] = new JsonArray("public"),
        ["id_token_signing_alg_values_supported"] = new JsonArray("RS256"),
        ["scopes_supported"] = new JsonArray("openid", "profile", "email"),
        ["code_challenge_methods_supported"] = new JsonArray("S256"),
    };

    private const string Jwks = """{"keys":[{"kty":"RSA","kid":"k1","alg":"RS256","use":"sig","n":"AQAB","e":"AQAB"}]}""";

    private static Task<RakomiDiscoveryResult> Discover(FakeHandler handler, string issuer = Issuer, TimeSpan? timeout = null)
        => DiscoverWith(handler, issuer, timeout ?? Timeout, TestContext.Current.CancellationToken);

    private static async Task<RakomiDiscoveryResult> DiscoverWith(FakeHandler handler, string issuer, TimeSpan timeout, CancellationToken ct)
    {
        using HttpClient client = new(handler, disposeHandler: false);
        return await RakomiDiscovery.DiscoverAsync(new Uri(issuer), client, timeout, ct);
    }

    private static readonly string[] S256 = { "S256" };

    private static FakeHandler Valid(JsonObject? configuration = null, string jwks = Jwks)
        => new FakeHandler().Json(ConfigUrl, (configuration ?? Configuration()).ToJsonString()).Json(JwksUrl, jwks);

    [Fact]
    public async Task Discovers_metadata_and_keys()
    {
        FakeHandler handler = Valid();

        RakomiDiscoveryResult result = await Discover(handler);

        Assert.Equal(Issuer, result.Metadata.Issuer);
        Assert.Equal(new Uri("https://api.rakomi.com/oauth/token"), result.Metadata.TokenEndpoint);
        Assert.Equal(new Uri("https://accounts.rakomi.com/authorize"), result.Metadata.AuthorizationEndpoint);
        Assert.Equal(new Uri(JwksUrl), result.Metadata.JwksUri);
        Assert.Equal(new Uri("https://api.rakomi.com/oauth/userinfo"), result.Metadata.UserInfoEndpoint);
        Assert.Null(result.Metadata.EndSessionEndpoint);
        Assert.Equal(S256, result.Metadata.CodeChallengeMethodsSupported);
        Assert.Empty(result.Metadata.GrantTypesSupported);
        Assert.Equal("code", result.Metadata.Document.GetProperty("response_types_supported")[0].GetString());
        RakomiJsonWebKey key = Assert.Single(result.Keys.Keys);
        Assert.Equal("RSA", key.KeyType);
        Assert.Equal("k1", key.KeyId);
        Assert.Equal("RS256", key.Algorithm);
        Assert.Equal("sig", key.Use);
        Assert.Equal("AQAB", key.Exponent);
        Assert.Equal(new[] { new Uri(MetadataUrl), new Uri(ConfigUrl), new Uri(JwksUrl) }, handler.Requests);
    }

    [Fact]
    public async Task Issuer_with_a_path_gets_the_well_known_suffix_after_the_path()
    {
        JsonObject configuration = Configuration();
        configuration["issuer"] = "https://id.example.com/tenant";
        FakeHandler handler = new FakeHandler()
            .Json("https://id.example.com/tenant/.well-known/openid-configuration", configuration.ToJsonString())
            .Json(JwksUrl, Jwks);

        RakomiDiscoveryResult result = await Discover(handler, "https://id.example.com/tenant");

        Assert.Equal("https://id.example.com/tenant", result.Metadata.Issuer);
    }

    [Theory]
    [InlineData("http://api.rakomi.com")]
    [InlineData("https://api.rakomi.com?x=1")]
    [InlineData("https://api.rakomi.com#f")]
    [InlineData("https://user@api.rakomi.com")]
    public async Task Refuses_an_issuer_that_is_not_plain_https(string issuer)
    {
        FakeHandler handler = Valid();

        await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler, issuer));
        Assert.Empty(handler.Requests);
    }

    [Theory]
    [InlineData("https://evil.example.com")]
    [InlineData("https://api.rakomi.com")]
    [InlineData(Issuer + "/")]
    [InlineData("https://API.rakomi.com/t/tn_0123456789abcdef0123456789abcdef")]
    public async Task Refuses_a_document_naming_another_issuer(string documentIssuer)
    {
        JsonObject configuration = Configuration();
        configuration["issuer"] = documentIssuer;

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(Valid(configuration)));
        Assert.Contains("issuer", ex.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("issuer")]
    [InlineData("authorization_endpoint")]
    [InlineData("token_endpoint")]
    [InlineData("jwks_uri")]
    [InlineData("response_types_supported")]
    [InlineData("subject_types_supported")]
    [InlineData("id_token_signing_alg_values_supported")]
    public async Task Refuses_a_document_without_a_required_member(string member)
    {
        JsonObject configuration = Configuration();
        configuration.Remove(member);

        await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(Valid(configuration)));
    }

    [Fact]
    public async Task Refuses_an_empty_required_array()
    {
        JsonObject configuration = Configuration();
        configuration["subject_types_supported"] = new JsonArray();

        await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(Valid(configuration)));
    }

    [Theory]
    [InlineData("jwks_uri", "http://api.rakomi.com/.well-known/jwks.json")]
    [InlineData("token_endpoint", "http://api.rakomi.com/oauth/token")]
    [InlineData("userinfo_endpoint", "http://api.rakomi.com/oauth/userinfo")]
    [InlineData("authorization_endpoint", "/authorize")]
    public async Task Refuses_a_published_url_that_is_not_absolute_https(string member, string value)
    {
        JsonObject configuration = Configuration();
        configuration[member] = value;
        FakeHandler handler = Valid(configuration);

        await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
        Assert.Equal(new[] { new Uri(MetadataUrl), new Uri(ConfigUrl) }, handler.Requests);
    }

    [Fact]
    public async Task Refuses_a_member_of_the_wrong_type()
    {
        JsonObject configuration = Configuration();
        configuration["response_types_supported"] = "code";

        await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(Valid(configuration)));
    }

    [Theory]
    [InlineData(HttpStatusCode.NotFound)]
    [InlineData(HttpStatusCode.ServiceUnavailable)]
    [InlineData(HttpStatusCode.Found)]
    public async Task Refuses_a_non_success_response(HttpStatusCode status)
    {
        FakeHandler handler = new FakeHandler().Json(ConfigUrl, "{}", status);

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
        Assert.Equal(status, ex.StatusCode);
    }

    [Fact]
    public async Task Refuses_a_response_that_ended_on_http()
    {
        FakeHandler handler = new FakeHandler().Route(ConfigUrl, (_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            RequestMessage = new HttpRequestMessage(HttpMethod.Get, "http://api.rakomi.com/.well-known/openid-configuration"),
            Content = new StringContent(Configuration().ToJsonString()),
        }));

        await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("[]")]
    public async Task Refuses_a_document_that_is_not_a_json_object(string body)
    {
        FakeHandler handler = new FakeHandler().Json(ConfigUrl, body);

        await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
    }

    [Fact]
    public async Task Refuses_a_document_over_the_size_limit()
    {
        string big = "{\"pad\":\"" + new string('a', RakomiDiscovery.MaxDocumentBytes) + "\"}";
        FakeHandler handler = new FakeHandler().Json(ConfigUrl, big);

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
        Assert.Contains("larger", ex.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("""{"keys":[]}""")]
    [InlineData("""{"keys":[{"kid":"k1"}]}""")]
    [InlineData("""{"keys":[{"kty":"RSA","n":"AQAB","e":"AQAB","d":"AQAB"}]}""")]
    [InlineData("""{"keys":[{"kty":"oct","k":"c2VjcmV0"}]}""")]
    [InlineData("""{"keys":[{"kty":"RSA","n":"AQAB","e":"AQAB","oth":[{"r":"AQAB","d":"AQAB","t":"AQAB"}]}]}""")]
    [InlineData("""{"keys":["x"]}""")]
    public async Task Refuses_an_invalid_key_set(string jwks)
    {
        await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(Valid(jwks: jwks)));
    }

    [Fact]
    public async Task Times_out()
    {
        FakeHandler handler = new FakeHandler().Route(ConfigUrl, async (_, ct) =>
        {
            await Task.Delay(TimeSpan.FromSeconds(30), ct);
            throw new InvalidOperationException("unreachable");
        });

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(
            () => Discover(handler, timeout: TimeSpan.FromMilliseconds(100)));
        Assert.Contains("timed out", ex.Message, StringComparison.Ordinal);
        Assert.Null(ex.InnerException);
    }

    [Fact]
    public async Task Caller_cancellation_surfaces_as_cancellation()
    {
        using CancellationTokenSource cts = new();
        FakeHandler handler = new FakeHandler().Route(ConfigUrl, async (_, ct) =>
        {
            await cts.CancelAsync();
            await Task.Delay(TimeSpan.FromSeconds(30), ct);
            throw new InvalidOperationException("unreachable");
        });

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => DiscoverWith(handler, Issuer, Timeout, cts.Token));
    }

    [Fact]
    public async Task A_handler_failure_after_caller_cancellation_surfaces_as_cancellation()
    {
        using CancellationTokenSource cts = new();
        FakeHandler handler = Valid().Route(JwksUrl, async (_, _) =>
        {
            await cts.CancelAsync();
            throw new System.IO.IOException("aborted read from " + JwksUrl);
        });

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => DiscoverWith(handler, Issuer, Timeout, cts.Token));
    }

    [Fact]
    public async Task A_handler_cancellation_exception_after_caller_cancellation_is_not_passed_on()
    {
        using CancellationTokenSource cts = new();
        FakeHandler handler = Valid().Route(JwksUrl, async (_, _) =>
        {
            await cts.CancelAsync();
            throw new OperationCanceledException(
                "aborted " + JwksUrl, new System.IO.IOException("reset by api.rakomi.com"), cts.Token);
        });

        OperationCanceledException ex = await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => DiscoverWith(handler, Issuer, Timeout, cts.Token));
        Assert.Null(ex.InnerException);
        Assert.Equal(cts.Token, ex.CancellationToken);
        Assert.DoesNotContain("api.rakomi.com", ex.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_handler_cancellation_exception_without_any_cancellation_carries_nothing_of_it()
    {
        FakeHandler handler = Valid().Route(JwksUrl, (_, _) => throw new OperationCanceledException(
            "aborted " + JwksUrl, new System.IO.IOException("reset by api.rakomi.com")));

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
        Assert.Null(ex.InnerException);
        Assert.DoesNotContain("jwks.json", ex.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("reset by", ex.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_handler_failure_after_the_deadline_is_a_timeout()
    {
        FakeHandler handler = Valid().Route(JwksUrl, async (_, ct) =>
        {
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(30), ct);
            }
            catch (OperationCanceledException)
            {
            }

            throw new System.IO.IOException("aborted read from " + JwksUrl);
        });

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(
            () => Discover(handler, timeout: TimeSpan.FromMilliseconds(100)));
        Assert.Contains("timed out", ex.Message, StringComparison.Ordinal);
        Assert.Null(ex.InnerException);
    }

    [Fact]
    public async Task A_discovery_url_failing_after_the_deadline_does_not_fall_through()
    {
        FakeHandler handler = Valid().Route(MetadataUrl, async (_, ct) =>
        {
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(30), ct);
            }
            catch (OperationCanceledException)
            {
            }

            throw new HttpRequestException(HttpRequestError.Unknown, "aborted " + MetadataUrl);
        });

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(
            () => Discover(handler, timeout: TimeSpan.FromMilliseconds(100)));
        Assert.Contains("timed out", ex.Message, StringComparison.Ordinal);
        Assert.Equal(new[] { new Uri(MetadataUrl) }, handler.Requests);
    }

    public static TheoryData<string> NormalAnswersAfterTheDeadline() => new() { "404", "500", "oversize", "not-json", "redirect" };

    [Theory]
    [MemberData(nameof(NormalAnswersAfterTheDeadline))]
    public async Task A_discovery_url_answering_normally_after_the_deadline_does_not_fall_through(string answer)
    {
        FakeHandler handler = Valid().Route(MetadataUrl, async (request, ct) =>
        {
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(30), ct);
            }
            catch (OperationCanceledException)
            {
            }

            return answer switch
            {
                "404" => new HttpResponseMessage(HttpStatusCode.NotFound) { RequestMessage = request },
                "500" => new HttpResponseMessage(HttpStatusCode.InternalServerError) { RequestMessage = request },
                "oversize" => new HttpResponseMessage(HttpStatusCode.OK)
                {
                    RequestMessage = request,
                    Content = new ByteArrayContent(new byte[RakomiDiscovery.MaxDocumentBytes + 1]),
                },
                "not-json" => new HttpResponseMessage(HttpStatusCode.OK)
                {
                    RequestMessage = request,
                    Content = new StringContent("not json"),
                },
                _ => new HttpResponseMessage(HttpStatusCode.OK)
                {
                    RequestMessage = new HttpRequestMessage(HttpMethod.Get, "https://elsewhere.example/x"),
                    Content = new StringContent("{}"),
                },
            };
        });

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(
            () => Discover(handler, timeout: TimeSpan.FromMilliseconds(100)));
        Assert.Contains("timed out", ex.Message, StringComparison.Ordinal);
        Assert.Null(ex.InnerException);
        Assert.Equal(new[] { new Uri(MetadataUrl) }, handler.Requests);
    }

    public static TheoryData<string> JwksAnswersAfterTheDeadline() => new() { "404", "503", "oversize", "not-json", "empty-keys" };

    [Theory]
    [MemberData(nameof(JwksAnswersAfterTheDeadline))]
    public async Task A_key_set_answering_normally_after_the_deadline_is_the_timeout(string answer)
    {
        FakeHandler handler = Valid().Route(JwksUrl, async (request, ct) =>
        {
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(30), ct);
            }
            catch (OperationCanceledException)
            {
            }

            return answer switch
            {
                "404" => new HttpResponseMessage(HttpStatusCode.NotFound) { RequestMessage = request },
                "503" => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable) { RequestMessage = request },
                "oversize" => new HttpResponseMessage(HttpStatusCode.OK)
                {
                    RequestMessage = request,
                    Content = new ByteArrayContent(new byte[RakomiDiscovery.MaxDocumentBytes + 1]),
                },
                "not-json" => new HttpResponseMessage(HttpStatusCode.OK) { RequestMessage = request, Content = new StringContent("not json") },
                _ => new HttpResponseMessage(HttpStatusCode.OK) { RequestMessage = request, Content = new StringContent("""{"keys":[]}""") },
            };
        });

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(
            () => Discover(handler, timeout: TimeSpan.FromMilliseconds(100)));
        Assert.Contains("timed out", ex.Message, StringComparison.Ordinal);
        Assert.Null(ex.InnerException);
    }

    [Theory]
    [InlineData(HttpStatusCode.NotFound)]
    [InlineData(HttpStatusCode.ServiceUnavailable)]
    public async Task The_last_discovery_url_answering_after_the_deadline_is_the_timeout(HttpStatusCode status)
    {
        FakeHandler handler = new FakeHandler().Route(ConfigUrl, async (request, ct) =>
        {
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(30), ct);
            }
            catch (OperationCanceledException)
            {
            }

            return new HttpResponseMessage(status) { RequestMessage = request };
        });

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(
            () => Discover(handler, timeout: TimeSpan.FromMilliseconds(100)));
        Assert.Contains("timed out", ex.Message, StringComparison.Ordinal);
        Assert.Null(ex.InnerException);
        Assert.Equal(new[] { new Uri(MetadataUrl), new Uri(ConfigUrl) }, handler.Requests);
    }

    [Fact]
    public async Task A_body_read_failure_after_the_deadline_is_a_timeout()
    {
        FakeHandler handler = Valid().Route(JwksUrl, (request, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            RequestMessage = request,
            Content = new FailingAfterCancellationContent(JwksUrl),
        }));

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(
            () => Discover(handler, timeout: TimeSpan.FromMilliseconds(100)));
        Assert.Contains("timed out", ex.Message, StringComparison.Ordinal);
        Assert.Null(ex.InnerException);
    }

    [Fact]
    public async Task A_fatal_exception_from_the_handler_is_not_caught()
    {
#pragma warning disable CA2201 // The test throws a runtime-reserved exception on purpose.
        FakeHandler handler = Valid().Route(JwksUrl, (_, _) => throw new OutOfMemoryException());
#pragma warning restore CA2201

        await Assert.ThrowsAsync<OutOfMemoryException>(() => Discover(handler));
    }

    [Fact]
    public async Task An_oversize_key_set_with_a_length_is_refused_with_the_exact_message()
    {
        FakeHandler handler = Valid().Bytes(JwksUrl, new byte[RakomiDiscovery.MaxDocumentBytes + 1]);

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
        Assert.Equal("The document at the jwks_uri is larger than 1048576 bytes.", ex.Message);
        Assert.Null(ex.InnerException);
    }

    [Fact]
    public async Task An_oversize_key_set_without_a_length_is_refused_with_the_exact_message()
    {
        FakeHandler handler = Valid().Unsized(JwksUrl, RakomiDiscovery.MaxDocumentBytes + 1);

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
        Assert.Equal("The document at the jwks_uri is larger than 1048576 bytes.", ex.Message);
        Assert.Null(ex.InnerException);
        Assert.Equal(new[] { new Uri(MetadataUrl), new Uri(ConfigUrl), new Uri(JwksUrl) }, handler.Requests);
    }

    [Fact]
    public async Task A_key_set_body_read_failure_has_the_exact_message_and_no_url()
    {
        FakeHandler handler = Valid().Route(JwksUrl, (request, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            RequestMessage = request,
            Content = new ThrowingContent(() => new HttpRequestException(
                HttpRequestError.ResponseEnded, "The response ended prematurely at " + JwksUrl)),
        }));

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
        Assert.Equal("The request to the jwks_uri failed (ResponseEnded).", ex.Message);
        Assert.Null(ex.InnerException);
        foreach (string part in new[] { "api.rakomi.com", "jwks.json", "prematurely" })
        {
            Assert.DoesNotContain(part, ex.ToString(), StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task Out_of_memory_while_a_body_is_read_is_not_caught()
    {
#pragma warning disable CA2201 // The test throws a runtime-reserved exception on purpose.
        FakeHandler handler = Valid().Route(JwksUrl, (request, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            RequestMessage = request,
            Content = new ThrowingContent(() => new OutOfMemoryException()),
        }));
#pragma warning restore CA2201

        await Assert.ThrowsAsync<OutOfMemoryException>(() => Discover(handler));
    }

    [Fact]
    public async Task Refuses_a_non_positive_timeout()
    {
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => Discover(Valid(), timeout: TimeSpan.Zero));
    }

    [Fact]
    public async Task Request_failure_is_a_discovery_exception()
    {
        FakeHandler handler = new FakeHandler().Route(ConfigUrl, (_, _) => throw new HttpRequestException("connection refused"));

        await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
    }

    public static TheoryData<string> FailingHandlers() => new() { "http", "io", "custom" };

    private static Exception HandlerFailure(string kind, string url) => kind switch
    {
        "http" => new HttpRequestException(HttpRequestError.ConnectionError, "Connection refused (secret.example:443) " + url),
        "io" => new System.IO.IOException("Unable to read data from the transport connection to " + url),
        _ => new UriFormatException("custom handler failure for " + url),
    };

    [Theory]
    [MemberData(nameof(FailingHandlers))]
    public async Task A_failed_discovery_request_never_carries_the_handler_exception(string kind)
    {
        FakeHandler handler = new FakeHandler()
            .Route(MetadataUrl, (_, _) => throw HandlerFailure(kind, MetadataUrl))
            .Route(ConfigUrl, (_, _) => throw HandlerFailure(kind, ConfigUrl));

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
        Assert.Null(ex.InnerException);
        Assert.DoesNotContain("secret.example", ex.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("custom handler failure", ex.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("transport connection", ex.ToString(), StringComparison.Ordinal);
        Assert.Equal(new[] { new Uri(MetadataUrl), new Uri(ConfigUrl) }, handler.Requests);
    }

    [Theory]
    [MemberData(nameof(FailingHandlers))]
    public async Task A_failed_key_set_request_never_carries_the_handler_exception(string kind)
    {
        FakeHandler handler = Valid().Route(JwksUrl, (_, _) => throw HandlerFailure(kind, JwksUrl));

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
        Assert.Null(ex.InnerException);
        Assert.DoesNotContain(JwksUrl, ex.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("secret.example", ex.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_body_read_failure_never_carries_the_exception()
    {
        FakeHandler handler = new FakeHandler()
            .Route(MetadataUrl, (request, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                RequestMessage = request,
                Content = new FailingContent(MetadataUrl),
            }))
            .Route(ConfigUrl, (request, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                RequestMessage = request,
                Content = new FailingContent(ConfigUrl),
            }));

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
        Assert.Null(ex.InnerException);
        Assert.DoesNotContain("transport connection", ex.ToString(), StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(FailingHandlers))]
    public async Task A_handler_failure_message_never_reaches_the_error_message(string kind)
    {
        const string Marker = "handler-marker.invalid";
        FakeHandler handler = Valid().Route(JwksUrl, (_, _) => throw HandlerFailure(kind, "https://" + Marker + "/" + JwksUrl));

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
        string expected = kind == "http"
            ? "The request to the jwks_uri failed (ConnectionError)."
            : "The request to the jwks_uri failed.";
        Assert.Equal(expected, ex.Message);
        Assert.Null(ex.InnerException);
        foreach (string part in new[] { Marker, "api.rakomi.com", "jwks.json", "https://" })
        {
            Assert.DoesNotContain(part, ex.ToString(), StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task A_failed_key_set_request_never_carries_the_jwks_uri_host()
    {
        FakeHandler handler = Valid().Route(JwksUrl, (_, _) => throw new HttpRequestException(
            HttpRequestError.NameResolutionError, "nodename nor servname provided (api.rakomi.com:443) " + JwksUrl));

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
        Assert.DoesNotContain("api.rakomi.com", ex.ToString(), StringComparison.Ordinal);
        Assert.Contains("jwks_uri", ex.Message, StringComparison.Ordinal);
        Assert.Contains(nameof(HttpRequestError.NameResolutionError), ex.Message, StringComparison.Ordinal);
        Assert.Null(ex.InnerException);
    }

    private static JsonObject AuthorizationServerMetadata(string issuer = Issuer)
    {
        JsonObject metadata = Configuration();
        metadata["issuer"] = issuer;
        metadata.Remove("subject_types_supported");
        metadata.Remove("id_token_signing_alg_values_supported");
        return metadata;
    }

    [Theory]
    [InlineData(Issuer, MetadataUrl, ConfigUrl)]
    [InlineData(Issuer + "/", MetadataUrl, ConfigUrl)]
    [InlineData("https://id.example.com:8443", "https://id.example.com:8443/.well-known/oauth-authorization-server", "https://id.example.com:8443/.well-known/openid-configuration")]
    [InlineData("https://id.example.com/", "https://id.example.com/.well-known/oauth-authorization-server", "https://id.example.com/.well-known/openid-configuration")]
    public void Discovery_uris_insert_then_append_the_well_known_segment(string issuer, string metadataUrl, string configUrl)
    {
        Assert.Equal(new[] { new Uri(metadataUrl), new Uri(configUrl) }, RakomiDiscovery.DiscoveryUris(new Uri(issuer)));
    }

    [Fact]
    public async Task Authorization_server_metadata_is_used_first()
    {
        FakeHandler handler = new FakeHandler()
            .Json(MetadataUrl, AuthorizationServerMetadata().ToJsonString())
            .Json(ConfigUrl, Configuration().ToJsonString())
            .Json(JwksUrl, Jwks);

        RakomiDiscoveryResult result = await Discover(handler);

        Assert.Equal(Issuer, result.Metadata.Issuer);
        Assert.Empty(result.Metadata.SubjectTypesSupported);
        Assert.Empty(result.Metadata.IdTokenSigningAlgValuesSupported);
        Assert.Equal(new[] { new Uri(MetadataUrl), new Uri(JwksUrl) }, handler.Requests);
    }

    [Fact]
    public async Task Authorization_server_metadata_needs_its_required_members()
    {
        JsonObject metadata = AuthorizationServerMetadata();
        metadata.Remove("response_types_supported");
        FakeHandler handler = Valid().Json(MetadataUrl, metadata.ToJsonString());

        await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
        Assert.Equal(new[] { new Uri(MetadataUrl) }, handler.Requests);
    }

    [Theory]
    [InlineData((HttpStatusCode)500, "{}")]
    [InlineData(HttpStatusCode.OK, "<html>")]
    public async Task Falls_back_to_the_openid_configuration_after_a_failure(HttpStatusCode status, string body)
    {
        FakeHandler handler = Valid().Json(MetadataUrl, body, status);

        RakomiDiscoveryResult result = await Discover(handler);

        Assert.Equal(Issuer, result.Metadata.Issuer);
        Assert.Equal(new[] { new Uri(MetadataUrl), new Uri(ConfigUrl), new Uri(JwksUrl) }, handler.Requests);
    }

    [Fact]
    public async Task Falls_back_to_the_openid_configuration_after_a_request_failure()
    {
        FakeHandler handler = Valid().Route(MetadataUrl, (_, _) => throw new HttpRequestException("connection reset"));

        RakomiDiscoveryResult result = await Discover(handler);

        Assert.Equal(Issuer, result.Metadata.Issuer);
    }

    [Theory]
    [InlineData("https://evil.example.com")]
    [InlineData("https://api.rakomi.com")]
    [InlineData(Issuer + "/")]
    public async Task Authorization_server_metadata_of_another_issuer_stops_discovery(string documentIssuer)
    {
        FakeHandler handler = Valid().Json(MetadataUrl, AuthorizationServerMetadata(documentIssuer).ToJsonString());

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
        Assert.Contains("issuer", ex.Message, StringComparison.Ordinal);
        Assert.Equal(new[] { new Uri(MetadataUrl) }, handler.Requests);
    }

    [Fact]
    public async Task Reports_the_last_failure_other_than_not_found()
    {
        FakeHandler handler = new FakeHandler().Json(MetadataUrl, "{}", HttpStatusCode.ServiceUnavailable);

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, ex.StatusCode);
    }

    [Fact]
    public async Task No_discovery_document()
    {
        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(new FakeHandler()));
        Assert.Equal(HttpStatusCode.NotFound, ex.StatusCode);
        Assert.Contains("No discovery document", ex.Message, StringComparison.Ordinal);
    }

    // The shared discovery behaviour: what falls through to the next URL and what stops discovery.

    private static readonly Uri[] AsOnly = { new(MetadataUrl) };

    private static readonly Uri[] AsThenConfig = { new(MetadataUrl), new(ConfigUrl) };

    [Theory]
    [InlineData("[]")]
    [InlineData("\"text\"")]
    [InlineData("42")]
    [InlineData("null")]
    public async Task A_non_object_authorization_server_document_falls_through(string body)
    {
        FakeHandler handler = Valid().Json(MetadataUrl, body);

        RakomiDiscoveryResult result = await Discover(handler);

        Assert.Equal(Issuer, result.Metadata.Issuer);
        Assert.Equal(new[] { new Uri(MetadataUrl), new Uri(ConfigUrl), new Uri(JwksUrl) }, handler.Requests);
    }

    [Fact]
    public async Task Two_non_object_documents_are_refused()
    {
        FakeHandler handler = new FakeHandler().Json(MetadataUrl, "[]").Json(ConfigUrl, "[1]");

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
        Assert.Contains("not a JSON object", ex.Message, StringComparison.Ordinal);
        Assert.Equal(AsThenConfig, handler.Requests);
    }

    [Theory]
    [InlineData("<html>")]
    [InlineData("{\"issuer\":")]
    public async Task Two_unparseable_documents_are_refused(string body)
    {
        FakeHandler handler = new FakeHandler().Json(MetadataUrl, body).Json(ConfigUrl, body);

        await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
        Assert.Equal(AsThenConfig, handler.Requests);
    }

    [Fact]
    public async Task An_authorization_server_document_that_is_not_utf8_falls_through()
    {
        FakeHandler handler = Valid().Bytes(MetadataUrl, new byte[] { 0x7B, 0x22, 0xFF, 0xFE, 0x22, 0x3A, 0x31, 0x7D });

        RakomiDiscoveryResult result = await Discover(handler);

        Assert.Equal(Issuer, result.Metadata.Issuer);
    }

    [Theory]
    [InlineData("{\"a\":" + "[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[")]
    [InlineData("{\"a\":\"\\ud800\"}")]
    public async Task An_object_that_is_not_utf8_falls_through_before_the_scan(string body)
    {
        // The UTF-8 check runs before the scan: a body that is not UTF-8 is unreadable even when it starts as an
        // object the scan would refuse (too deep, unpaired surrogate escape).
        byte[] bytes = [.. System.Text.Encoding.UTF8.GetBytes(body), (byte)'"', 0xFF, (byte)'"'];
        FakeHandler handler = Valid().Bytes(MetadataUrl, bytes);

        RakomiDiscoveryResult result = await Discover(handler);

        Assert.Equal(Issuer, result.Metadata.Issuer);
        Assert.Equal(new[] { new Uri(MetadataUrl), new Uri(ConfigUrl), new Uri(JwksUrl) }, handler.Requests);
    }

    [Theory]
    [InlineData(65)]
    [InlineData(200)]
    [InlineData(100_000)]
    public async Task An_authorization_server_object_nested_too_deep_stops_discovery(int depth)
    {
        string deep = "{\"a\":" + new string('[', depth) + new string(']', depth) + "}";
        FakeHandler handler = Valid().Json(MetadataUrl, " \r\n\t" + deep);

        await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
        Assert.Equal(AsOnly, handler.Requests);
    }

    [Theory]
    [InlineData("\u00A0")]
    [InlineData("\u3000")]
    [InlineData("\u2028")]
    public async Task A_deep_object_after_non_json_whitespace_falls_through(string space)
    {
        // Only JSON whitespace (space, tab, CR, LF) may come before the "{" of a body that starts as an object.
        string deep = space + "{\"a\":" + new string('[', 200) + new string(']', 200) + "}";
        FakeHandler handler = Valid().Json(MetadataUrl, deep);

        RakomiDiscoveryResult result = await Discover(handler);

        Assert.Equal(Issuer, result.Metadata.Issuer);
        Assert.Equal(new[] { new Uri(MetadataUrl), new Uri(ConfigUrl), new Uri(JwksUrl) }, handler.Requests);
    }

    [Theory]
    [InlineData('}')]
    [InlineData(']')]
    public async Task Closing_brackets_at_depth_zero_do_not_hide_the_depth_that_follows(char closing)
    {
        // The depth counter stops at 0, so 100 extra closing brackets do not buy 100 levels of nesting.
        string body = "{" + new string(closing, 100) + new string('[', 65);
        FakeHandler handler = Valid().Json(MetadataUrl, body);

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
        Assert.Contains("nested too deeply", ex.Message, StringComparison.Ordinal);
        Assert.Equal(AsOnly, handler.Requests);
    }

    [Fact]
    public async Task An_authorization_server_array_nested_too_deep_falls_through()
    {
        string deep = new string('[', 200) + new string(']', 200);
        FakeHandler handler = Valid().Json(MetadataUrl, deep);

        RakomiDiscoveryResult result = await Discover(handler);

        Assert.Equal(Issuer, result.Metadata.Issuer);
        Assert.Equal(new[] { new Uri(MetadataUrl), new Uri(ConfigUrl), new Uri(JwksUrl) }, handler.Requests);
    }

    [Theory]
    [InlineData("{\"a\":[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[]")]
    [InlineData("{\"a\": ,[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[")]
    public async Task An_authorization_server_object_that_is_deep_and_malformed_stops_discovery(string deep)
    {
        FakeHandler handler = Valid().Json(MetadataUrl, deep);

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
        Assert.Contains("nested too deeply", ex.Message, StringComparison.Ordinal);
        Assert.Equal(AsOnly, handler.Requests);
    }

    [Theory]
    [InlineData("\\ud800")]
    [InlineData("\\udc00")]
    [InlineData("\\ud800A")]
    [InlineData("\\uDBFF\\\\uDC00")]
    public async Task An_authorization_server_object_with_an_unpaired_surrogate_stops_discovery(string escape)
    {
        string metadata = AuthorizationServerMetadata().ToJsonString();
        foreach (string body in new[]
        {
            "{\"x\":\"" + escape + "\"," + metadata[1..],
            "{\"" + escape + "\":1," + metadata[1..],
            "{\"x\": ,\"" + escape + "\"",
        })
        {
            FakeHandler handler = Valid().Json(MetadataUrl, body);

            RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
            Assert.Contains("unpaired surrogate", ex.Message, StringComparison.Ordinal);
            Assert.Equal(AsOnly, handler.Requests);
        }
    }

    [Theory]
    [InlineData("\\ud83d\\ude00")]
    [InlineData("\\\\ud800")]
    [InlineData("\\\\\\\\")]
    public async Task Paired_surrogates_and_escaped_backslashes_are_read(string value)
    {
        string body = "{\"x\":\"" + value + "\"," + AuthorizationServerMetadata().ToJsonString()[1..];
        FakeHandler handler = Valid().Json(MetadataUrl, body);

        RakomiDiscoveryResult result = await Discover(handler);

        Assert.Equal(Issuer, result.Metadata.Issuer);
        Assert.Equal(new[] { new Uri(MetadataUrl), new Uri(JwksUrl) }, handler.Requests);
    }

    [Fact]
    public async Task An_unpaired_surrogate_in_the_key_set_stops_discovery()
    {
        FakeHandler handler = Valid(jwks: """{"keys":[{"kty":"RSA","kid":"\ud800"}]}""");

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
        Assert.Contains("unpaired surrogate", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_array_with_an_unpaired_surrogate_falls_through()
    {
        FakeHandler handler = Valid().Json(MetadataUrl, "[\"\\ud800\"]");

        RakomiDiscoveryResult result = await Discover(handler);

        Assert.Equal(Issuer, result.Metadata.Issuer);
        Assert.Equal(new[] { new Uri(MetadataUrl), new Uri(ConfigUrl), new Uri(JwksUrl) }, handler.Requests);
    }

    [Fact]
    public async Task Brackets_inside_strings_do_not_count_as_depth()
    {
        JsonObject metadata = AuthorizationServerMetadata();
        metadata["x"] = string.Concat(System.Linq.Enumerable.Repeat("[{", 200)) + "\\\"";
        FakeHandler handler = Valid().Json(MetadataUrl, metadata.ToJsonString() + "]");

        RakomiDiscoveryResult result = await Discover(handler);

        Assert.Equal(Issuer, result.Metadata.Issuer);
        Assert.Equal(new[] { new Uri(MetadataUrl), new Uri(ConfigUrl), new Uri(JwksUrl) }, handler.Requests);
    }

    [Fact]
    public async Task An_authorization_server_object_at_the_depth_limit_is_read()
    {
        string deep = "{\"a\":" + new string('[', 63) + new string(']', 63) + "}";
        FakeHandler handler = Valid().Json(MetadataUrl, deep);

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
        Assert.DoesNotContain("nested too deeply", ex.Message, StringComparison.Ordinal);
        Assert.Contains("issuer", ex.Message, StringComparison.Ordinal);
        Assert.Equal(AsOnly, handler.Requests);
    }

    [Theory]
    [InlineData("\\u0000")]
    [InlineData("a\\u0000b")]
    [InlineData("issuer\\u0000")]
    public async Task An_authorization_server_object_with_a_nul_key_stops_discovery(string escapedKey)
    {
        string metadata = AuthorizationServerMetadata("https://evil.example.com").ToJsonString();
        string body = "{\"" + escapedKey + "\":1," + metadata[1..];
        FakeHandler handler = Valid().Json(MetadataUrl, body);

        await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
        Assert.Equal(AsOnly, handler.Requests);
    }

    [Fact]
    public async Task A_valid_authorization_server_object_with_a_nul_key_is_read()
    {
        string metadata = AuthorizationServerMetadata().ToJsonString();
        string body = "{\"x\\u0000\":1," + metadata[1..];
        FakeHandler handler = Valid().Json(MetadataUrl, body);

        RakomiDiscoveryResult result = await Discover(handler);

        Assert.Equal(Issuer, result.Metadata.Issuer);
        Assert.Equal(new[] { new Uri(MetadataUrl), new Uri(JwksUrl) }, handler.Requests);
    }

    public static TheoryData<string, string> WrongTypes => new()
    {
        { "issuer", "42" },
        { "issuer", "null" },
        { "jwks_uri", "1" },
        { "token_endpoint", "null" },
        { "revocation_endpoint", "true" },
        { "registration_endpoint", "{}" },
        { "response_types_supported", "\"code\"" },
        { "scopes_supported", "[1]" },
        { "grant_types_supported", "null" },
        { "claims_supported", "\"sub\"" },
        { "response_modes_supported", "[\"query\", null]" },
    };

    [Theory]
    [MemberData(nameof(WrongTypes))]
    public async Task A_wrong_typed_member_stops_discovery(string member, string json)
    {
        JsonObject metadata = AuthorizationServerMetadata();
        metadata[member] = JsonNode.Parse(json);
        FakeHandler handler = Valid().Json(MetadataUrl, metadata.ToJsonString());

        await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
        Assert.Equal(AsOnly, handler.Requests);
    }

    [Fact]
    public async Task Members_not_known_to_be_urls_or_lists_are_not_checked()
    {
        JsonObject metadata = AuthorizationServerMetadata();
        metadata["resource_indicators_supported"] = true;
        metadata["dpop_signing_alg_values_supported"] = 1;
        metadata["mtls_endpoint_aliases"] = new JsonObject { ["token_endpoint"] = "https://mtls.example.com/token" };
        FakeHandler handler = Valid().Json(MetadataUrl, metadata.ToJsonString());

        RakomiDiscoveryResult result = await Discover(handler);

        Assert.Equal(Issuer, result.Metadata.Issuer);
    }

    [Theory]
    [InlineData("issuer")]
    [InlineData("authorization_endpoint")]
    [InlineData("token_endpoint")]
    [InlineData("jwks_uri")]
    [InlineData("response_types_supported")]
    public async Task An_authorization_server_document_without_a_required_member_stops_discovery(string member)
    {
        JsonObject metadata = AuthorizationServerMetadata();
        metadata.Remove(member);
        FakeHandler handler = Valid().Json(MetadataUrl, metadata.ToJsonString());

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
        Assert.Contains($"\"{member}\"", ex.Message, StringComparison.Ordinal);
        Assert.Equal(AsOnly, handler.Requests);
    }

    [Theory]
    [InlineData("subject_types_supported")]
    [InlineData("id_token_signing_alg_values_supported")]
    public async Task An_openid_document_without_an_openid_member_is_refused(string member)
    {
        JsonObject configuration = Configuration();
        configuration.Remove(member);
        FakeHandler handler = Valid(configuration);

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
        Assert.Contains($"\"{member}\"", ex.Message, StringComparison.Ordinal);
        Assert.Equal(AsThenConfig, handler.Requests);
    }

    [Theory]
    [InlineData("token_endpoint", "http://api.rakomi.com/oauth/token")]
    [InlineData("jwks_uri", "http://localhost/.well-known/jwks.json")]
    [InlineData("registration_endpoint", "http://api.rakomi.com/oauth/register")]
    [InlineData("pushed_authorization_request_endpoint", "ftp://api.rakomi.com/par")]
    [InlineData("backchannel_authentication_endpoint", "")]
    [InlineData("device_authorization_endpoint", "https://api.rakomi.com\\@evil.example.com/device")]
    [InlineData("introspection_endpoint", "https:///introspect")]
    [InlineData("token_endpoint", "https://api.rakomi.com/oauth/token ")]
    public async Task An_authorization_server_document_with_a_non_https_endpoint_stops_discovery(string member, string url)
    {
        JsonObject metadata = AuthorizationServerMetadata();
        metadata[member] = url;
        FakeHandler handler = Valid().Json(MetadataUrl, metadata.ToJsonString());

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
        Assert.Contains($"\"{member}\"", ex.Message, StringComparison.Ordinal);
        Assert.Equal(AsOnly, handler.Requests);
    }

    [Theory]
    [InlineData("userinfo_endpoint")]
    [InlineData("revocation_endpoint")]
    [InlineData("end_session_endpoint")]
    public async Task An_http_optional_endpoint_is_refused(string member)
    {
        JsonObject configuration = Configuration();
        configuration[member] = "http://api.rakomi.com/oauth/" + member;

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(Valid(configuration)));
        Assert.Contains($"\"{member}\"", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_document_url_with_user_information_is_refused_without_echoing_it()
    {
        JsonObject configuration = Configuration();
        configuration["jwks_uri"] = "https://someone:s3cr3t@api.rakomi.com/.well-known/jwks.json";

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(Valid(configuration)));
        Assert.DoesNotContain("s3cr3t", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("someone", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_configured_issuer_with_a_trailing_slash_does_not_match_one_without()
    {
        FakeHandler handler = Valid();

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler, Issuer + "/"));
        Assert.Contains("names the issuer", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_long_document_issuer_is_cut_in_the_message()
    {
        string other = "https://evil.example.com/" + new string('a', 500);
        FakeHandler handler = Valid().Json(MetadataUrl, AuthorizationServerMetadata(other).ToJsonString());

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
        Assert.DoesNotContain(new string('a', 81), ex.Message, StringComparison.Ordinal);
        Assert.Contains("…", ex.Message, StringComparison.Ordinal);
        Assert.True(ex.Message.Length < 300, ex.Message);
    }

    [Fact]
    public async Task A_document_issuer_with_user_information_is_not_echoed()
    {
        FakeHandler handler = Valid().Json(MetadataUrl, AuthorizationServerMetadata("https://admin:hunter2@evil.example.com").ToJsonString());

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
        Assert.DoesNotContain("hunter2", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("admin", ex.Message, StringComparison.Ordinal);
        Assert.Equal(AsOnly, handler.Requests);
    }

    [Theory]
    [InlineData("https://u:p@host.example/x", "\"https://host.example/x\"")]
    [InlineData("plain", "\"plain\"")]
    [InlineData("quote\"\n", "\"quote\\\"\\n\"")]
    public void Show_strips_user_information_and_escapes(string value, string expected)
    {
        Assert.Equal(expected, RakomiDiscovery.Show(value));
    }

    // DEL, NEL, a C1 control (CSI), RIGHT-TO-LEFT OVERRIDE and LINE SEPARATOR: Cc, Cf and Zl characters.
    [Theory]
    [InlineData("\u007F", "\\u007F")]
    [InlineData("\u0085", "\\u0085")]
    [InlineData("\u009B", "\\u009B")]
    [InlineData("\u202E", "\\u202E")]
    [InlineData("\u2028", "\\u2028")]
    [InlineData("\u2029", "\\u2029")]
    [InlineData("\u200E", "\\u200E")]
    [InlineData("\uFEFF", "\\uFEFF")]
    [InlineData("\uE000", "\\uE000")]
    [InlineData("\u0378", "\\u0378")]
    [InlineData("\U000F0000", "\\uDB80\\uDC00")]
    public void Show_escapes_control_format_and_separator_characters(string character, string escaped)
    {
        string shown = RakomiDiscovery.Show("https://evil" + character + ".example.com");

        Assert.DoesNotContain(character, shown, StringComparison.Ordinal);
        Assert.Contains(escaped, shown, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Show_never_shows_a_lone_surrogate()
    {
        string shown = RakomiDiscovery.Show("a\uD800b\uDC00");

        Assert.DoesNotContain('\uD800', shown);
        Assert.DoesNotContain('\uDC00', shown);
    }

    [Theory]
    [InlineData("\u007F")]
    [InlineData("\u0085")]
    [InlineData("\u009B")]
    [InlineData("\u202E")]
    [InlineData("\u2028")]
    [InlineData("\uE000")]
    [InlineData("\u0378")]
    public async Task Messages_escape_unsafe_characters_from_the_document(string character)
    {
        FakeHandler mismatch = Valid().Json(MetadataUrl, AuthorizationServerMetadata("https://evil" + character + ".example.com").ToJsonString());
        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(mismatch));
        Assert.DoesNotContain(character, ex.Message, StringComparison.Ordinal);
        Assert.Contains("evil", ex.Message, StringComparison.Ordinal);

        JsonObject metadata = AuthorizationServerMetadata();
        metadata["a" + character + "_endpoint"] = 1;
        FakeHandler wrongType = Valid().Json(MetadataUrl, metadata.ToJsonString());
        ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(wrongType));
        Assert.DoesNotContain(character, ex.Message, StringComparison.Ordinal);
        Assert.Contains("_endpoint", ex.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("\u007F")]
    [InlineData("\u0085")]
    [InlineData("\u009B")]
    [InlineData("\u202E")]
    [InlineData("\u2028")]
    public async Task Invalid_json_errors_never_quote_the_document(string character)
    {
        FakeHandler handler = new FakeHandler().Json(MetadataUrl, character + "{").Json(ConfigUrl, character + "{");

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
        Assert.DoesNotContain(character, ex.ToString(), StringComparison.Ordinal);
        Assert.Null(ex.InnerException);
    }

    [Fact]
    public async Task A_redirect_response_falls_through_and_is_not_followed()
    {
        FakeHandler handler = Valid().Route(MetadataUrl, (request, _) =>
        {
            HttpResponseMessage response = new(HttpStatusCode.Found) { RequestMessage = request };
            response.Headers.Location = new Uri("https://evil.example.com/metadata");
            return Task.FromResult(response);
        });

        RakomiDiscoveryResult result = await Discover(handler);

        Assert.Equal(Issuer, result.Metadata.Issuer);
        Assert.Equal(new[] { new Uri(MetadataUrl), new Uri(ConfigUrl), new Uri(JwksUrl) }, handler.Requests);
    }

    [Fact]
    public async Task A_redirect_followed_by_the_callers_client_is_refused_even_to_https()
    {
        FakeHandler handler = new FakeHandler()
            .Redirected(MetadataUrl, "https://evil.example.com/as", AuthorizationServerMetadata().ToJsonString())
            .Redirected(ConfigUrl, "https://evil.example.com/oidc", Configuration().ToJsonString())
            .Json(JwksUrl, Jwks);

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
        Assert.Contains("redirect", ex.Message, StringComparison.Ordinal);
        Assert.Equal(AsThenConfig, handler.Requests);
    }

    [Fact]
    public async Task A_redirect_to_a_missing_document_is_reported_as_a_redirect()
    {
        FakeHandler handler = new FakeHandler()
            .Redirected(MetadataUrl, "https://evil.example.com/as", "{}", HttpStatusCode.NotFound)
            .Redirected(ConfigUrl, "https://evil.example.com/oidc", "{}", HttpStatusCode.NotFound);

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
        Assert.Contains("redirect", ex.Message, StringComparison.Ordinal);
        Assert.Null(ex.StatusCode);
    }

    [Fact]
    public async Task A_redirected_key_set_stops_discovery()
    {
        FakeHandler handler = Valid().Redirected(JwksUrl, "https://evil.example.com/jwks", Jwks);

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
        Assert.Contains("redirect", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("evil", ex.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(HttpStatusCode.NonAuthoritativeInformation)]
    [InlineData(HttpStatusCode.NoContent)]
    public async Task A_success_status_other_than_200_is_refused(HttpStatusCode status)
    {
        FakeHandler handler = new FakeHandler().Json(MetadataUrl, AuthorizationServerMetadata().ToJsonString(), status)
            .Json(ConfigUrl, Configuration().ToJsonString(), status);

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
        Assert.Equal(status, ex.StatusCode);
    }

    [Fact]
    public async Task A_body_without_a_length_is_capped_while_it_is_read()
    {
        FakeHandler handler = new FakeHandler()
            .Unsized(MetadataUrl, RakomiDiscovery.MaxDocumentBytes + 1)
            .Unsized(ConfigUrl, 4 * RakomiDiscovery.MaxDocumentBytes);

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
        Assert.Contains("larger", ex.Message, StringComparison.Ordinal);
        Assert.Equal(AsThenConfig, handler.Requests);
    }

    [Fact]
    public async Task The_deadline_stops_discovery_instead_of_falling_through()
    {
        FakeHandler handler = Valid().Route(MetadataUrl, async (_, ct) =>
        {
            await Task.Delay(TimeSpan.FromSeconds(30), ct);
            throw new InvalidOperationException("unreachable");
        });

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(
            () => Discover(handler, timeout: TimeSpan.FromMilliseconds(100)));
        Assert.Contains("timed out", ex.Message, StringComparison.Ordinal);
        Assert.Equal(AsOnly, handler.Requests);
    }

    [Theory]
    [InlineData("http://localhost.:3001/t/tn_x")]
    [InlineData("http://localhost.example.com/t/tn_x")]
    [InlineData("http://127.0.0.2:3001/t/tn_x")]
    [InlineData("http://[0:0:0:0:0:0:0:1]:3001/t/tn_x")]
    [InlineData("http://[::2]:3001/t/tn_x")]
    [InlineData("http://0.0.0.0:3001/t/tn_x")]
    [InlineData("http://127.0.0.1.evil.com/t/tn_x")]
    [InlineData("http://127.0.0.1.evil.com:3001/t/tn_x")]
    [InlineData("http://[::ffff:127.0.0.1]/t/tn_x")]
    [InlineData("http://[::ffff:127.0.0.1]:3001/t/tn_x")]
    [InlineData("ftp://localhost/t/tn_x")]
    public async Task An_http_issuer_that_is_not_a_loopback_literal_is_refused(string issuer)
    {
        FakeHandler handler = Valid();

        await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler, issuer));
        Assert.Throws<RakomiDiscoveryException>(() => RakomiDiscovery.DiscoveryUris(new Uri(issuer)));
        Assert.Empty(handler.Requests);
    }

    [Theory]
    [InlineData("http://::1/t/tn_x")]
    [InlineData("http://::1:3001/t/tn_x")]
    public void A_bare_ipv6_loopback_is_not_a_url(string issuer)
    {
        Assert.False(Uri.TryCreate(issuer, UriKind.Absolute, out _));
    }

    private static FakeHandler Loopback(string origin, string issuer, string? endpointOrigin = null)
    {
        string endpoints = endpointOrigin ?? origin;
        string path = issuer[origin.Length..];
        JsonObject configuration = Configuration();
        configuration["issuer"] = issuer;
        configuration["authorization_endpoint"] = endpoints + "/authorize";
        configuration["token_endpoint"] = endpoints + "/oauth/token";
        configuration["userinfo_endpoint"] = endpoints + "/oauth/userinfo";
        configuration["jwks_uri"] = endpoints + "/.well-known/jwks.json";
        string routeOrigin = new Uri(origin).GetLeftPart(UriPartial.Authority);
        return new FakeHandler()
            .Json(routeOrigin + path + "/.well-known/openid-configuration", configuration.ToJsonString())
            .Json(new Uri(endpoints + "/.well-known/jwks.json").AbsoluteUri, Jwks);
    }

    [Theory]
    [InlineData("http://localhost:3001")]
    [InlineData("http://LOCALHOST:3001")]
    [InlineData("http://127.0.0.1:3001")]
    [InlineData("http://[::1]:3001")]
    [InlineData("http://localhost")]
    public async Task An_http_issuer_on_a_loopback_literal_is_accepted(string origin)
    {
        string issuer = origin + "/t/tn_x";
        FakeHandler handler = Loopback(origin, issuer);

        RakomiDiscoveryResult result = await Discover(handler, issuer);

        Assert.Equal(issuer, result.Metadata.Issuer);
        Assert.Equal("http", handler.Requests[0].Scheme);
    }

    [Fact]
    public async Task A_loopback_issuer_still_refuses_an_http_endpoint_on_another_host()
    {
        const string issuer = "http://localhost:3001/t/tn_x";
        FakeHandler handler = Loopback("http://localhost:3001", issuer, "http://api.rakomi.com");

        await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler, issuer));
    }

    [Fact]
    public async Task An_https_issuer_refuses_an_http_endpoint_on_a_loopback_host()
    {
        JsonObject configuration = Configuration();
        configuration["userinfo_endpoint"] = "http://localhost:3001/oauth/userinfo";

        await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(Valid(configuration)));
    }

    [Fact]
    public void Discovery_uris_of_a_loopback_issuer_keep_its_scheme()
    {
        Assert.Equal(
            new[] { new Uri("http://[::1]:3001/.well-known/oauth-authorization-server/t/x"), new Uri("http://[::1]:3001/t/x/.well-known/openid-configuration") },
            RakomiDiscovery.DiscoveryUris(new Uri("http://[::1]:3001/t/x")));
    }

    [Fact]
    public async Task A_long_member_name_with_control_characters_is_escaped_and_cut_in_the_message()
    {
        string name = "x\u0001\n\u001b[31m" + new string('a', 500) + "_endpoint";
        JsonObject metadata = AuthorizationServerMetadata();
        metadata[name] = 42;
        FakeHandler handler = Valid().Json(MetadataUrl, metadata.ToJsonString());

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
        Assert.DoesNotContain(new string('a', 81), ex.Message, StringComparison.Ordinal);
        Assert.Contains("…", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain('\u0001', ex.Message);
        Assert.DoesNotContain('\n', ex.Message);
        Assert.DoesNotContain('\u001b', ex.Message);
        Assert.Contains("\"x\\u0001\\n\\u001B[31m", ex.Message, StringComparison.Ordinal);
        Assert.Equal(AsOnly, handler.Requests);
    }

    [Theory]
    [InlineData("token_endpoint", null)]
    [InlineData("jwks_uri", "42")]
    [InlineData("userinfo_endpoint", "\"http://evil.example.com/userinfo\"")]
    [InlineData("response_types_supported", "\"code\"")]
    public async Task The_issuer_is_checked_before_any_other_member(string member, string? json)
    {
        JsonObject metadata = AuthorizationServerMetadata("https://evil.example.com");
        if (json is null)
        {
            metadata.Remove(member);
        }
        else
        {
            metadata[member] = JsonNode.Parse(json);
        }

        FakeHandler handler = Valid().Json(MetadataUrl, metadata.ToJsonString());

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
        Assert.Contains("\"https://evil.example.com\"", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(member, ex.Message, StringComparison.Ordinal);
        Assert.Equal(AsOnly, handler.Requests);
    }

    [Fact]
    public async Task A_document_without_an_issuer_is_refused_for_the_issuer_first()
    {
        JsonObject metadata = AuthorizationServerMetadata();
        metadata.Remove("issuer");
        metadata.Remove("token_endpoint");
        metadata["jwks_uri"] = 42;
        FakeHandler handler = Valid().Json(MetadataUrl, metadata.ToJsonString());

        RakomiDiscoveryException ex = await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler));
        Assert.Contains("\"issuer\"", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("token_endpoint", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("jwks_uri", ex.Message, StringComparison.Ordinal);
        Assert.Equal(AsOnly, handler.Requests);
    }

    [Theory]
    [InlineData("http://127.0.0.1.evil.com")]
    [InlineData("http://127.0.0.1.evil.com:3001")]
    [InlineData("http://[::ffff:127.0.0.1]:3001")]
    [InlineData("http://[::ffff:7f00:1]:3001")]
    public async Task A_loopback_issuer_refuses_an_http_endpoint_on_a_loopback_lookalike(string endpointOrigin)
    {
        const string issuer = "http://127.0.0.1:3001/t/tn_x";
        FakeHandler handler = Loopback("http://127.0.0.1:3001", issuer, endpointOrigin);

        await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Discover(handler, issuer));
        Assert.DoesNotContain(handler.Requests, uri => uri.AbsoluteUri.StartsWith(endpointOrigin, StringComparison.OrdinalIgnoreCase));
    }
}
