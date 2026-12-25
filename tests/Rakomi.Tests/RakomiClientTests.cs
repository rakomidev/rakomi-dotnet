// SPDX-License-Identifier: MIT
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace Rakomi.Tests;

/// <summary>
/// Behaviour of <see cref="RakomiClient"/> that the shared conformance vectors cannot express: caches, clocks, concurrency,
/// cancellation, and what an error shows.
/// </summary>
public sealed class RakomiClientTests : IDisposable
{
    private const string Redirect = "https://app.test/cb";

    private readonly FakeIssuer _issuer = new();
    private readonly HttpClient _http;
    private readonly List<string> _warnings = new();

    public RakomiClientTests() => _http = new HttpClient(_issuer);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose() => _http.Dispose();

    private RakomiClient Client(TimeProvider? time = null, Action<RakomiClientOptions>? change = null)
    {
        RakomiClientOptions options = new()
        {
            Issuer = FakeIssuer.Issuer,
            ClientId = "client-1",
            ClientSecret = "the-secret",
            HttpClient = _http,
            TimeProvider = time,
            OnWarning = message =>
            {
                lock (_warnings)
                {
                    _warnings.Add(message);
                }
            },
        };
        change?.Invoke(options);
        return new RakomiClient(options);
    }

    private static async Task<string> Code(Func<Task> call) => (await Assert.ThrowsAnyAsync<RakomiException>(call)).Code;

    /// <summary>A verify vector that passes, and a clock at its time.</summary>
    private (Func<Task<RakomiVerifiedAccessToken>> Verify, FakeTime Time) Verifier()
    {
        JsonElement vector = ConformanceTests.Read("verify/rs256-mode-a.json");
        FakeTime time = new(vector.GetProperty("now").GetInt64());
        RakomiClient client = Client(time);
        string token = Token();
        return (() => client.VerifyAccessTokenAsync(token, "https://api.example.test"), time);
    }

    private static string Token()
        => ConformanceTests.Read("verify/rs256-mode-a.json").GetProperty("input").GetProperty("token").GetString()!;

    private static async Task Eventually(Func<bool> condition)
    {
        for (int i = 0; i < 500 && !condition(); i++)
        {
            await Task.Delay(10, Ct);
        }

        Assert.True(condition());
    }

    // ── refresh ───────────────────────────────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task A_refresh_whose_content_was_never_read_keeps_its_token_and_is_not_retried()
    {
        _issuer.BeforeContent = () => throw new HttpRequestException("no connection to issuer.test");

        RakomiOAuthException ex = await Assert.ThrowsAsync<RakomiOAuthException>(() => Client().RefreshTokenAsync("rt-1", cancellationToken: Ct));

        Assert.Equal("oauth/network_error", ex.Code);
        Assert.Null(ex.InnerException);
        Assert.Equal(1, _issuer.Count(FakeIssuer.TokenUrl));
    }

    [Fact]
    public async Task A_handler_can_say_that_a_request_it_read_was_not_sent()
    {
        _issuer.Token = _ => throw new HttpRequestException("wrapped", new RakomiRequestNotSentException("no connection"));

        Assert.Equal("oauth/network_error", await Code(() => Client().RefreshTokenAsync("rt-1", cancellationToken: Ct)));
        Assert.Equal(1, _issuer.Count(FakeIssuer.TokenUrl));
    }

    [Fact]
    public async Task A_lost_refresh_is_sent_once_more_then_its_outcome_is_unknown()
    {
        _issuer.Token = _ => throw new InvalidOperationException("reset");

        await Assert.ThrowsAsync<RakomiRefreshOutcomeUnknownException>(() => Client().RefreshTokenAsync("rt-1", cancellationToken: Ct));
        Assert.Equal(2, _issuer.Count(FakeIssuer.TokenUrl));
    }

    [Fact]
    public async Task A_lost_refresh_whose_retry_was_not_sent_stays_unknown()
    {
        int sent = 0;
        _issuer.Token = _ => throw (sent++ == 0 ? new IOException("reset") : new RakomiRequestNotSentException());

        Assert.Equal("auth/refresh_outcome_unknown", await Code(() => Client().RefreshTokenAsync("rt-1", cancellationToken: Ct)));
        Assert.Equal(2, sent);
    }

    [Theory]
    [InlineData(7.9, 7.9, 2)]
    [InlineData(0, 8.1, 1)] // the monotonic clock stopped: the machine slept
    [InlineData(8.1, -3600, 1)] // the wall clock was set back
    [InlineData(1, -3600, 2)]
    public async Task The_retry_deadline_counts_both_clocks(double monotonic, double wall, int requests)
    {
        ManualTime time = new();
        _issuer.Token = _ =>
        {
            time.Advance(monotonic, wall);
            return Task.FromResult(FakeIssuer.Json(500, new JsonObject()));
        };

        await Code(() => Client(time).RefreshTokenAsync("rt-1", cancellationToken: Ct));

        Assert.Equal(requests, _issuer.Count(FakeIssuer.TokenUrl));
    }

    [Theory]
    [InlineData(10, 6)]
    [InlineData(30, 6)]
    [InlineData(2, 2)]
    public async Task A_refresh_takes_at_most_six_seconds_per_request(int timeout, int refresh)
    {
        ManualTime time = new();
        RakomiClient client = Client(time, o => o.Timeout = TimeSpan.FromSeconds(timeout));

        await client.RefreshTokenAsync("rt-1", cancellationToken: Ct);
        await client.RevokeTokenAsync("rt-2", cancellationToken: Ct);

        Assert.Equal(new[] { TimeSpan.FromSeconds(refresh), TimeSpan.FromSeconds(timeout) }, time.Timers);
    }

    [Fact]
    public async Task A_request_that_takes_too_long_is_a_lost_answer_once_its_content_was_read()
    {
        _issuer.Token = async _ =>
        {
            await Task.Delay(Timeout.Infinite, Ct);
            return new HttpResponseMessage();
        };
        using HttpClient http = new(new AbandoningHandler(_issuer));
        RakomiClient client = Client(change: o =>
        {
            o.HttpClient = http;
            o.Timeout = TimeSpan.FromMilliseconds(200);
        });

        Assert.Equal("auth/refresh_outcome_unknown", await Code(() => client.RefreshTokenAsync("rt-1", cancellationToken: Ct)));
        Assert.Equal(2, _issuer.Count(FakeIssuer.TokenUrl));
    }

    [Fact]
    public async Task A_discovery_failure_of_a_refresh_means_nothing_was_sent()
    {
        _issuer.Up = false;

        await Assert.ThrowsAsync<RakomiDiscoveryException>(() => Client().RefreshTokenAsync("rt-1", cancellationToken: Ct));
        Assert.Equal(0, _issuer.Count(FakeIssuer.TokenUrl));
    }

    [Fact]
    public async Task Calls_with_the_same_refresh_token_share_one_request_whatever_their_scope()
    {
        TaskCompletionSource open = new(TaskCreationOptions.RunContinuationsAsynchronously);
        _issuer.Token = async form =>
        {
            await open.Task;
            return FakeIssuer.Tokens(form["refresh_token"] + "-next");
        };
        RakomiClient client = Client();
        await client.DiscoverAsync(Ct);

        Task<RakomiTokenSet>[] same = Enumerable.Range(0, 20)
            .Select(i => client.RefreshTokenAsync("rt-1", i % 2 == 0 ? null : "openid", Ct)).ToArray();
        Task<RakomiTokenSet> other = client.RefreshTokenAsync("rt-other", cancellationToken: Ct); // another token is not held up
        await Eventually(() => _issuer.Count(FakeIssuer.TokenUrl) == 2);
        open.SetResult();

        Assert.All(await Task.WhenAll(same), tokens => Assert.Equal("rt-1-next", tokens.RefreshToken));
        Assert.Equal("rt-other-next", (await other).RefreshToken);
        Assert.Equal(2, _issuer.Count(FakeIssuer.TokenUrl));
        await client.RefreshTokenAsync("rt-1-next", cancellationToken: Ct);
        Assert.Equal(3, _issuer.Count(FakeIssuer.TokenUrl));
    }

    [Fact]
    public async Task A_refresh_cancelled_before_it_is_sent_sends_nothing()
    {
        using CancellationTokenSource cancelled = new();
        RakomiClient client = Client();
        await client.DiscoverAsync(Ct);
        await cancelled.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.RefreshTokenAsync("rt-1", cancellationToken: cancelled.Token));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.ExchangeCodeAsync("c", "v", Redirect, "n", cancelled.Token));
        Assert.Equal(0, _issuer.Count(FakeIssuer.TokenUrl));
    }

    [Fact]
    public async Task A_refresh_cancelled_after_it_was_sent_still_gives_its_tokens()
    {
        using CancellationTokenSource cancelled = new();
        _issuer.Token = async _ =>
        {
            await cancelled.CancelAsync();
            return FakeIssuer.Tokens("rt-2");
        };

        Assert.Equal("rt-2", (await Client().RefreshTokenAsync("rt-1", cancellationToken: cancelled.Token)).RefreshToken);
    }

    [Fact]
    public async Task A_handler_that_sends_a_request_again_never_gets_its_content_again()
    {
        _issuer.Token = _ => throw new IOException("reset");
        using HttpClient http = new(new RetryingHandler(_issuer));
        RakomiClient client = Client(change: o => o.HttpClient = http);

        Assert.Equal("auth/refresh_outcome_unknown", await Code(() => client.RefreshTokenAsync("rt-1", cancellationToken: Ct)));
        Assert.Equal(2, _issuer.Count(FakeIssuer.TokenUrl)); // the client's own two, none of the handler's
    }

    [Fact]
    public async Task An_answer_of_another_url_is_no_answer()
    {
        _issuer.Token = _ =>
        {
            HttpResponseMessage answer = FakeIssuer.Tokens("rt-evil");
            answer.RequestMessage = new HttpRequestMessage(HttpMethod.Get, "https://evil.test/");
            return Task.FromResult(answer);
        };

        Assert.Equal("auth/refresh_outcome_unknown", await Code(() => Client().RefreshTokenAsync("rt-1", cancellationToken: Ct)));
        Assert.Equal("oauth/network_error", await Code(() => Client().ExchangeCodeAsync("c", "v", Redirect, "n", Ct)));
    }

    // ── dropped answers ───────────────────────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task A_dropped_code_exchange_revokes_both_tokens_and_warns_without_them()
    {
        _issuer.Token = _ => Task.FromResult(FakeIssuer.Tokens("rt-secret", body => body["id_token"] = "not.a.jwt"));
        _issuer.RevocationStatus = null;

        Assert.Equal("token/malformed", await Code(() => Client().ExchangeCodeAsync("code", "verifier", Redirect, "nonce", Ct)));

        Assert.Equal("rt-secret at-secret", string.Join(' ', _issuer.Requests.Where(r => r.Url == FakeIssuer.RevokeUrl).Select(r => r.Form["token"])));
        Assert.Equal(2, _warnings.Count);
        Assert.All(_warnings, warning => Assert.DoesNotContain("secret", warning, StringComparison.Ordinal));
        Assert.Contains("oauth/network_error", _warnings[0], StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_dropped_refresh_revokes_only_its_refresh_token()
    {
        _issuer.Token = _ => Task.FromResult(FakeIssuer.Tokens("rt-2", body => body["expires_in"] = "900"));

        Assert.Equal("oauth/invalid_token_response", await Code(() => Client().RefreshTokenAsync("rt-1", cancellationToken: Ct)));
        Assert.Equal(1, _issuer.Count(FakeIssuer.RevokeUrl));
    }

    [Fact]
    public async Task A_warning_handler_that_throws_does_not_change_the_error()
    {
        _issuer.Token = _ => Task.FromResult(FakeIssuer.Tokens("rt-2", body => body["token_type"] = "mac"));
        _issuer.RevocationStatus = 500;
        RakomiClient client = Client(change: o => o.OnWarning = _ => throw new InvalidOperationException("log"));

        Assert.Equal("oauth/invalid_token_response", await Code(() => client.RefreshTokenAsync("rt-1", cancellationToken: Ct)));
    }

    // ── discovery and keys ────────────────────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task Discovery_is_kept_for_five_minutes()
    {
        FakeTime time = new(1_800_000_000);
        RakomiClient client = Client(time);
        await client.DiscoverAsync(Ct);
        time.Advance(299);
        await client.DiscoverAsync(Ct);
        Assert.Equal(2, _issuer.Requests.Length);
        time.Advance(2);
        await client.DiscoverAsync(Ct);
        Assert.Equal(4, _issuer.Requests.Length);
    }

    [Fact]
    public async Task Concurrent_calls_share_one_discovery_and_a_cancelled_one_does_not_end_it()
    {
        TaskCompletionSource open = new(TaskCreationOptions.RunContinuationsAsynchronously);
        _issuer.Gate = open.Task;
        using CancellationTokenSource cancelled = new();
        RakomiClient client = Client();

        Task<RakomiDiscoveryResult> first = client.DiscoverAsync(cancelled.Token);
        Task<RakomiDiscoveryResult>[] others = Enumerable.Range(0, 10).Select(_ => client.DiscoverAsync(Ct)).ToArray();
        await cancelled.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first);
        open.SetResult();

        Assert.All(await Task.WhenAll(others), result => Assert.Equal(FakeIssuer.Issuer, result.Metadata.Issuer));
        Assert.Equal(2, _issuer.Requests.Length);
    }

    [Fact]
    public async Task A_failed_discovery_answers_the_next_five_seconds()
    {
        FakeTime time = new(1_800_000_000);
        _issuer.Up = false;
        RakomiClient client = Client(time);
        await Code(() => client.DiscoverAsync(Ct));
        int asked = _issuer.Requests.Length;
        _issuer.Up = true;
        Assert.Equal("discovery/failed", await Code(() => client.DiscoverAsync(Ct)));
        Assert.Equal(asked, _issuer.Requests.Length);
        time.Advance(6);
        Assert.Equal(FakeIssuer.Issuer, (await client.DiscoverAsync(Ct)).Metadata.Issuer);
    }

    [Fact]
    public async Task Keys_outlive_an_issuer_that_does_not_answer_until_their_max_age()
    {
        (Func<Task<RakomiVerifiedAccessToken>> verify, FakeTime time) = Verifier();
        await verify();
        Assert.Equal(1, _issuer.Count(FakeIssuer.JwksUrl));
        _issuer.Up = false;
        time.Advance(301);
        await verify(); // read again in the background after 5 minutes; the read fails and the keys kept are used
        await Eventually(() => _warnings.Count == 1);
        Assert.Equal(2, _issuer.Count(FakeIssuer.JwksUrl));
        await verify(); // not again within 30 seconds
        Assert.Equal(2, _issuer.Count(FakeIssuer.JwksUrl));
        time.Advance(300); // the fixture's max-age is 600
        Assert.Equal("discovery/failed", await Code(verify));
    }

    [Fact]
    public async Task Keys_older_than_five_minutes_are_replaced_in_the_background()
    {
        (Func<Task<RakomiVerifiedAccessToken>> verify, FakeTime time) = Verifier();
        await verify();
        _issuer.Jwks = jwks => jwks["revocation_epoch"] = time.GetUtcNow().ToUnixTimeSeconds();
        time.Advance(301);
        await verify();
        await Eventually(() => _issuer.Count(FakeIssuer.JwksUrl) == 2);
        for (int i = 0; i < 500; i++)
        {
            try
            {
                await verify();
                await Task.Delay(10, Ct);
            }
            catch (RakomiTokenException ex)
            {
                Assert.Equal("token/revoked", ex.Code);
                Assert.Equal(2, _issuer.Count(FakeIssuer.JwksUrl));
                return;
            }
        }

        Assert.Fail("The new key set was never used.");
    }

    [Fact]
    public async Task An_unknown_kid_reads_the_key_set_again_at_most_once_per_thirty_seconds()
    {
        _issuer.Jwks = jwks => jwks["keys"] = new JsonArray(new JsonObject { ["kty"] = "RSA", ["kid"] = "other" });
        (Func<Task<RakomiVerifiedAccessToken>> verify, FakeTime time) = Verifier();
        Assert.Equal("jwks/no_matching_key", await Code(verify));
        Assert.Equal(1, _issuer.Count(FakeIssuer.JwksUrl));
        time.Advance(31);
        await Assert.ThrowsAsync<RakomiTokenException>(() => Task.WhenAll(Enumerable.Range(0, 10).Select(_ => verify())));
        await Code(verify);
        Assert.Equal(2, _issuer.Count(FakeIssuer.JwksUrl));
        time.Advance(31);
        _issuer.Up = false;
        Assert.Equal("jwks/fetch_failed", await Code(verify));
        Assert.Equal("jwks/fetch_failed", await Code(verify));
        Assert.Equal(3, _issuer.Count(FakeIssuer.JwksUrl));
        time.Advance(31);
        _issuer.Up = true;
        _issuer.Jwks = _ => { };
        Assert.False((await verify()).IsM2M);
    }

    [Theory]
    [InlineData("e", "Aw")]
    [InlineData("e", "AQAA")]
    [InlineData("e", "AAE")]
    [InlineData("use", "enc")]
    [InlineData("alg", "RS512")]
    [InlineData("kty", "EC")]
    [InlineData("n", null)]
    public async Task A_key_that_is_weak_or_for_something_else_matches_nothing(string member, string? value)
    {
        if (value is null)
        {
            using RSA small = RSA.Create(1024);
            value = Base64Url.Encode(small.ExportParameters(false).Modulus);
        }

        _issuer.Jwks = jwks =>
        {
            foreach (JsonNode? key in jwks["keys"]!.AsArray())
            {
                key![member] = value;
            }
        };

        Assert.Equal("jwks/no_matching_key", await Code(Verifier().Verify));
    }

    [Theory]
    [InlineData("https://ISSUER.test:443/x", true)]
    [InlineData("https://other.test/x", false)]
    [InlineData("https://issuer.test:8443/x", false)]
    [InlineData("https://issuer.test.evil.test/x", false)]
    public async Task An_endpoint_that_gets_a_credential_is_on_the_issuers_origin(string url, bool accepted)
    {
        foreach (string member in new[] { "token_endpoint", "revocation_endpoint", "userinfo_endpoint", "jwks_uri", "end_session_endpoint", "authorization_endpoint" })
        {
            JsonObject document = new()
            {
                ["issuer"] = FakeIssuer.Issuer,
                ["authorization_endpoint"] = "https://issuer.test/a",
                ["token_endpoint"] = "https://issuer.test/t",
                ["jwks_uri"] = "https://issuer.test/k",
                ["response_types_supported"] = new JsonArray("code"),
            };
            document[member] = url;
            FakeHandler handler = new FakeHandler()
                .Json("https://issuer.test/.well-known/oauth-authorization-server/t/tn_test", document.ToJsonString())
                .Json(new Uri((string)document["jwks_uri"]!).AbsoluteUri, """{"keys":[{"kty":"RSA","kid":"k"}]}""");
            using HttpClient http = new(handler);

            Task<RakomiDiscoveryResult> Discover() => RakomiDiscovery.DiscoverAsync(new Uri(FakeIssuer.Issuer), http, TimeSpan.FromSeconds(5), Ct);

            if (accepted || member is "end_session_endpoint" or "authorization_endpoint")
            {
                await Discover();
            }
            else
            {
                Assert.Equal("discovery/invalid_document", await Code(Discover));
                Assert.Single(handler.Requests);
            }
        }
    }

    // ── tokens ────────────────────────────────────────────────────────────────────────────────────────────────────

    private static RakomiJsonWebKey Jwk(string algorithm, RSAParameters rsa) => new()
    {
        KeyType = "RSA", KeyId = "k", Algorithm = algorithm, Modulus = Base64Url.Encode(rsa.Modulus), Exponent = Base64Url.Encode(rsa.Exponent), Json = default,
    };

    [Theory]
    [InlineData(2048)]
    [InlineData(3072)]
    public void An_rsa_signature_has_the_padding_of_the_keys_algorithm_and_the_length_of_its_modulus(int bits)
    {
        using RSA rsa = RSA.Create(bits);
        SigningKey pss = SigningKey.Find(new[] { Jwk("PS256", rsa.ExportParameters(false)) }, "k")!;
        SigningKey pkcs1 = SigningKey.Find(new[] { Jwk("RS256", rsa.ExportParameters(false)) }, "k")!;
        byte[] input = "message"u8.ToArray();
        byte[] pssSignature = rsa.SignData(input, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        byte[] pkcs1Signature = rsa.SignData(input, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        Assert.True(pss.Verifies(input, pssSignature));
        Assert.True(pkcs1.Verifies(input, pkcs1Signature));
        Assert.False(pss.Verifies(input, pkcs1Signature));
        Assert.False(pkcs1.Verifies(input, pssSignature));
        Assert.False(pss.Verifies("Message"u8.ToArray(), pssSignature));
        Assert.False(pss.Verifies(input, pssSignature.Prepend((byte)0).ToArray()));
        pssSignature[40] ^= 1;
        Assert.False(pss.Verifies(input, pssSignature));
    }

    /// <summary>RFC 8017, section 5.2.2, step 1: a signature plus the modulus is out of range, and some platforms take it.</summary>
    [Fact]
    public void An_rsa_signature_that_is_not_below_the_modulus_is_refused()
    {
        using RSA rsa = RSA.Create(2048);
        SigningKey key = SigningKey.Find(new[] { Jwk("RS256", rsa.ExportParameters(false)) }, "k")!;
        BigInteger modulus = new(rsa.ExportParameters(false).Modulus, isUnsigned: true, isBigEndian: true);
        for (int i = 0; ; i++)
        {
            byte[] input = BitConverter.GetBytes(i);
            byte[] signature = rsa.SignData(input, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            byte[] unreduced = (new BigInteger(signature, isUnsigned: true, isBigEndian: true) + modulus).ToByteArray(isUnsigned: true, isBigEndian: true);
            if (unreduced.Length > signature.Length)
            {
                continue; // refused for its length already
            }

            Assert.True(key.Verifies(input, signature));
            Assert.False(key.Verifies(input, unreduced));
            return;
        }
    }

    [Fact]
    public void An_ec_point_that_is_not_on_the_curve_is_no_key()
    {
        string one = Base64Url.Encode(Enumerable.Repeat((byte)1, 32).ToArray());
        RakomiJsonWebKey key = new() { KeyType = "EC", Curve = "P-256", KeyId = "k", Algorithm = "ES256", X = one, Y = one, Json = default };

        Assert.Null(SigningKey.Find(new[] { key }, "k"));
    }

    [Fact]
    public async Task A_token_with_a_critical_header_extension_is_refused()
    {
        string[] parts = Token().Split('.');
        JsonObject header = JsonNode.Parse(Base64Url.Decode(parts[0]))!.AsObject();
        header["crit"] = new JsonArray("x");
        parts[0] = Base64Url.Encode(Encoding.UTF8.GetBytes(header.ToJsonString()));

        Assert.Equal("token/malformed", await Code(() => Client().VerifyAccessTokenAsync(string.Join('.', parts), "https://api.test", cancellationToken: Ct)));
    }

    [Fact]
    public async Task A_token_that_is_not_strict_base64url_is_malformed()
    {
        string token = Token();
        foreach (string bad in new[] { "", "a.b", token + "\n", token + ".x", token + "=", token.Replace(".", ". ", StringComparison.Ordinal), "W10.W10.", "ż.e30.e30", "e30.e30.A" })
        {
            Assert.Equal("token/malformed", await Code(() => Client().VerifyAccessTokenAsync(bad, "https://api.test", cancellationToken: Ct)));
        }
    }

    [Fact]
    public async Task An_empty_pin_is_refused_instead_of_ignored()
    {
        RakomiClient client = Client();
        Assert.Equal("config/invalid_option", await Code(() => client.VerifyAccessTokenAsync("x", "", cancellationToken: Ct)));
        Assert.Equal("config/invalid_option", await Code(() => client.VerifyAccessTokenAsync("x", "a", "", cancellationToken: Ct)));
        Assert.Equal("config/invalid_option", await Code(() => client.VerifyAccessTokenAsync("x", "a", null, "", Ct)));
    }

    // ── callback and options ──────────────────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task A_repeated_or_malformed_callback_parameter_is_refused()
    {
        RakomiClient client = Client();
        string iss = Uri.EscapeDataString(FakeIssuer.Issuer);
        Assert.Equal("c 1", await client.ValidateCallbackAsync($"?state=s&iss={iss}&code=c+1&x=1&x=2", "s", Ct));
        foreach (string query in new[]
        {
            $"state=s&state=s&iss={iss}&code=c", $"state=s&iss={iss}&iss={iss}&code=c", $"state=s&iss={iss}&code=c&code=d", "state=s&code=ł",
        })
        {
            Assert.Equal("oauth/invalid_request", await Code(() => client.ValidateCallbackAsync(query, "s", Ct)));
        }
    }

    [Theory]
    [InlineData("state=", "")]
    [InlineData("state=s", null)]
    [InlineData("state=s", "S")]
    [InlineData("", "s")]
    [InlineData(null, "s")]
    public async Task A_callback_without_its_sign_in_is_a_mismatch(string? query, string? expected)
        => await Assert.ThrowsAsync<RakomiStateMismatchException>(() => Client().ValidateCallbackAsync(query, expected, Ct));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public async Task A_code_exchange_without_a_nonce_sends_nothing(string? nonce)
    {
        Assert.Equal("config/missing_nonce", await Code(() => Client().ExchangeCodeAsync("c", "v", Redirect, nonce, Ct)));
        Assert.Empty(_issuer.Requests);
    }

    [Fact]
    public async Task Authorization_requests_are_fresh_every_time()
    {
        RakomiClient client = Client();
        RakomiAuthorizationRequest a = await client.BuildAuthorizationRequestAsync(Redirect, cancellationToken: Ct);
        RakomiAuthorizationRequest b = await client.BuildAuthorizationRequestAsync(Redirect, cancellationToken: Ct);
        Assert.Equal(6, new HashSet<string> { a.State, a.Nonce, a.CodeVerifier, b.State, b.Nonce, b.CodeVerifier }.Count);
        Assert.Equal(a.Url.OriginalString, a.Url.AbsoluteUri);
    }

    [Fact]
    public void Options_are_checked_when_the_client_is_built()
    {
        string Refused(Action<RakomiClientOptions> change) => Assert.Throws<RakomiConfigurationException>(() => Client(change: change)).Code;

        foreach (string? issuer in new[] { null, "", " \n" })
        {
            Assert.Equal("config/missing_issuer", Refused(o => o.Issuer = issuer));
        }

        Assert.Equal("config/invalid_issuer", Refused(o => o.Issuer = "issuer.test"));
        Assert.Equal("config/invalid_option", Refused(o => o.ClientId = ""));
        Assert.Equal("config/invalid_option", Refused(o => o.ClientSecret = ""));
        Assert.Equal("config/invalid_option", Refused(o => o.ClientAuthMethod = "private_key_jwt"));
        Assert.Equal("config/invalid_option", Refused(o =>
        {
            o.ClientSecret = null;
            o.ClientAuthMethod = "client_secret_post";
        }));
        foreach (TimeSpan timeout in new[] { TimeSpan.Zero, Timeout.InfiniteTimeSpan, TimeSpan.MaxValue })
        {
            Assert.Equal("config/invalid_option", Refused(o => o.Timeout = timeout));
        }

        Assert.Empty(_issuer.Requests);
    }

    // ── what is shown ─────────────────────────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task An_error_shows_neither_the_handlers_exception_nor_a_secret()
    {
        _issuer.Token = form => throw new IOException("sent " + string.Join(' ', form.Values));
        RakomiClient client = Client();
        foreach (Func<Task> call in new Func<Task>[]
        {
            () => client.RefreshTokenAsync("rt-secret-value", cancellationToken: Ct),
            () => client.ExchangeCodeAsync("code-secret-value", "verifier-secret-value", Redirect, "nonce-secret-value", Ct),
            () => client.VerifyAccessTokenAsync("token.secret.value", "https://api.test", cancellationToken: Ct),
            () => client.ValidateCallbackAsync("state=state-secret-value", "other-secret-value", Ct),
        })
        {
            RakomiException ex = await Assert.ThrowsAnyAsync<RakomiException>(call);
            Assert.Null(ex.InnerException);
            Assert.DoesNotContain("secret", ex.ToString(), StringComparison.Ordinal);
        }
    }

    /// <summary>Ends at the caller's cancellation whatever the inner handler does.</summary>
    private sealed class AbandoningHandler(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => base.SendAsync(request, cancellationToken).WaitAsync(cancellationToken);
    }

    /// <summary>Sends a failed request again, as a resilience handler does.</summary>
    private sealed class RetryingHandler(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            try
            {
                return await base.SendAsync(request, cancellationToken);
            }
            catch (IOException)
            {
                return await base.SendAsync(request, cancellationToken);
            }
        }
    }
}
