// SPDX-License-Identifier: MIT
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;

namespace Rakomi.Tests;

/// <summary>
/// Serves the discovery fixture of the conformance vectors, answers the token endpoint with <see cref="Token"/> and the
/// revocation endpoint with <see cref="RevocationStatus"/>, and records what it received.
/// </summary>
internal sealed class FakeIssuer : HttpMessageHandler
{
    public const string Issuer = "https://issuer.test/t/tn_test";
    public const string TokenUrl = Issuer + "/oauth/token";
    public const string RevokeUrl = Issuer + "/oauth/revoke";
    public const string JwksUrl = Issuer + "/.well-known/jwks.json";

    private readonly JsonElement _fixture = ConformanceTests.Read("discovery/fixtures/full.json");
    private readonly List<(string Url, Dictionary<string, string> Form)> _requests = new();

    /// <summary>What the token endpoint does with a form it received.</summary>
    public Func<Dictionary<string, string>, Task<HttpResponseMessage>> Token { get; set; } = _ => Task.FromResult(Tokens("rt-2"));

    /// <summary>Runs before the content of a POST is read.</summary>
    public Func<Task>? BeforeContent { get; set; }

    /// <summary>Null: no answer arrives.</summary>
    public int? RevocationStatus { get; set; } = 200;

    /// <summary>False: no discovery document or key set can be read.</summary>
    public bool Up { get; set; } = true;

    /// <summary>Changes the key set served.</summary>
    public Action<JsonObject> Jwks { get; set; } = _ => { };

    /// <summary>Awaited before a GET is answered.</summary>
    public Task Gate { get; set; } = Task.CompletedTask;

    public (string Url, Dictionary<string, string> Form)[] Requests
    {
        get
        {
            lock (_requests)
            {
                return _requests.ToArray();
            }
        }
    }

    public int Count(string url) => Requests.Count(r => r.Url == url);

    public static HttpResponseMessage Json(int status, JsonObject body)
        => new((HttpStatusCode)status) { Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json") };

    public static HttpResponseMessage Tokens(string? refreshToken, Action<JsonObject>? change = null)
    {
        JsonObject body = new() { ["access_token"] = "at-secret", ["token_type"] = "Bearer", ["expires_in"] = 900 };
        if (refreshToken is not null)
        {
            body["refresh_token"] = refreshToken;
        }

        change?.Invoke(body);
        return Json(200, body);
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        string url = request.RequestUri!.OriginalString;
        if (request.Method == HttpMethod.Post)
        {
            if (BeforeContent is not null)
            {
                Record(url, new());
                await BeforeContent();
            }

            using MemoryStream received = new();
            await request.Content!.CopyToAsync(received, cancellationToken); // as a transport does, without buffering it
            string body = Encoding.UTF8.GetString(received.ToArray());
            Dictionary<string, string> form = VectorHandler.Form(body).ToDictionary();
            if (BeforeContent is null)
            {
                Record(url, form);
            }

            return url == TokenUrl ? await Token(form)
                : RevocationStatus is int status ? Json(status, new JsonObject())
                : throw new IOException("no answer for " + body);
        }

        Record(url, new());
        await Gate;
        if (!Up)
        {
            throw new HttpRequestException("down");
        }

        foreach (JsonElement exchange in _fixture.GetProperty("exchanges").EnumerateArray())
        {
            if (exchange.GetProperty("request").GetProperty("url").GetString() == url)
            {
                JsonElement served = exchange.GetProperty("response");
                JsonObject content = JsonNode.Parse(served.GetProperty("body").GetRawText())!.AsObject();
                if (url == JwksUrl)
                {
                    Jwks(content);
                }

                HttpResponseMessage answer = Json(200, content);
                if (served.GetProperty("headers").TryGetProperty("cache-control", out JsonElement cacheControl))
                {
                    answer.Headers.TryAddWithoutValidation("Cache-Control", cacheControl.GetString());
                }

                return answer;
            }
        }

        return Json(404, new JsonObject());
    }

    private void Record(string url, Dictionary<string, string> form)
    {
        lock (_requests)
        {
            _requests.Add((url, form));
        }
    }
}

/// <summary>A clock whose monotonic side the test moves too, and which records the timers created on it.</summary>
internal sealed class ManualTime : TimeProvider
{
    private long _timestamp = 1;
    private DateTimeOffset _now = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);

    public List<TimeSpan> Timers { get; } = new();

    public override long TimestampFrequency => 1000;

    public void Advance(double monotonicSeconds, double wallSeconds)
    {
        _timestamp += (long)(monotonicSeconds * 1000);
        _now = _now.AddSeconds(wallSeconds);
    }

    public override long GetTimestamp() => _timestamp;

    public override DateTimeOffset GetUtcNow() => _now;

    public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
    {
        Timers.Add(dueTime);
        return System.CreateTimer(callback, state, dueTime, period);
    }
}
