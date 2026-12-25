// SPDX-License-Identifier: MIT
using System;
using System.Collections.Concurrent;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace Rakomi.Tests;

/// <summary>
/// What the client makes of failures of a real connection, over the platform's own HTTP handler: a refresh token stays good
/// only when the request was certainly not sent. Discovery is answered by the test, the POST goes to a loopback socket.
/// </summary>
public sealed class ConnectionTests : IDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly ConcurrentQueue<string> _received = new();

    public ConnectionTests() => _listener.Start();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

    public void Dispose() => _listener.Dispose();

    /// <summary>Serves connections with <paramref name="serve"/> until the test ends.</summary>
    private void Accept(Func<NetworkStream, Task> serve) => _ = Task.Run(async () =>
    {
        while (true)
        {
            TcpClient connection = await _listener.AcceptTcpClientAsync(Ct);
            _ = Task.Run(async () =>
            {
                using (connection)
                {
                    await serve(connection.GetStream());
                }
            });
        }
    });

    /// <summary>Reads one request with its content.</summary>
    private async Task<bool> Receive(Stream stream)
    {
        StringBuilder text = new();
        byte[] buffer = new byte[4096];
        while (true)
        {
            int read = await stream.ReadAsync(buffer, Ct);
            if (read == 0)
            {
                return false;
            }

            text.Append(Encoding.ASCII.GetString(buffer, 0, read));
            string[] parts = text.ToString().Split("\r\n\r\n", 2);
            string? length = parts[0].Split("\r\n").FirstOrDefault(l => l.StartsWith("Content-Length: ", StringComparison.OrdinalIgnoreCase));
            if (parts.Length == 2 && length is not null && parts[1].Length >= int.Parse(length[16..], System.Globalization.CultureInfo.InvariantCulture))
            {
                _received.Enqueue(text.ToString());
                return true;
            }
        }
    }

    private async Task<string> Refresh(string scheme, string host = "127.0.0.1", int? port = null, double timeout = 5)
    {
        using HttpClient http = new(new DiscoveryOf($"{scheme}://{host}:{port ?? Port}"));
        return await Refresh(new RakomiClient(new RakomiClientOptions
        {
            Issuer = $"{scheme}://{host}:{port ?? Port}",
            ClientId = "client-1",
            HttpClient = http,
            Timeout = TimeSpan.FromSeconds(timeout),
        }));
    }

    private static async Task<string> Refresh(RakomiClient client)
    {
        try
        {
            return (await client.RefreshTokenAsync("rt-1", cancellationToken: Ct)).RefreshToken!;
        }
        catch (RakomiException ex)
        {
            Assert.DoesNotContain("127.0.0.1", ex.ToString(), StringComparison.Ordinal);
            return ex.Code;
        }
    }

    [Fact]
    public async Task Nothing_is_sent_without_a_connection()
    {
        int port = Port;
        _listener.Stop();
        Assert.Equal("oauth/network_error", await Refresh("http", port: port));
        Assert.Equal("oauth/network_error", await Refresh("https", "name.invalid", 443));
    }

    [Fact]
    public async Task Nothing_is_sent_to_a_server_without_a_valid_certificate()
    {
        using RSA key = RSA.Create(2048);
        CertificateRequest request = new("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using X509Certificate2 created = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
#if NET9_0_OR_GREATER
        using X509Certificate2 certificate = X509CertificateLoader.LoadPkcs12(created.Export(X509ContentType.Pfx), null);
#else
        using X509Certificate2 certificate = new(created.Export(X509ContentType.Pfx));
#endif
        Accept(async stream =>
        {
            await using SslStream tls = new(stream);
            await tls.AuthenticateAsServerAsync(certificate);
            await Receive(tls);
        });

        Assert.Equal("oauth/network_error", await Refresh("https", "localhost"));
        Assert.Empty(_received);
    }

    [Fact]
    public async Task The_time_running_out_in_the_handshake_sends_nothing()
        => Assert.Equal("oauth/network_error", await Refresh("https", timeout: 0.3)); // connects, and is never answered

    [Fact]
    public async Task The_time_running_out_after_the_request_left_is_a_lost_answer()
    {
        Accept(async stream =>
        {
            await Receive(stream);
            await Task.Delay(Timeout.Infinite, Ct);
        });

        Assert.Equal("auth/refresh_outcome_unknown", await Refresh("http", timeout: 0.3));
        Assert.Equal(2, _received.Count);
    }

    [Fact]
    public async Task A_connection_that_closes_without_an_answer_is_a_lost_answer()
    {
        Accept(async stream => await Receive(stream));

        Assert.Equal("auth/refresh_outcome_unknown", await Refresh("http"));
        Assert.Equal(2, _received.Count);
        Assert.All(_received, text => Assert.Contains("refresh_token=rt-1", text, StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_platform_never_sends_a_refresh_again_on_a_kept_connection_that_closed()
    {
        const string body = """{"access_token":"at","token_type":"Bearer","refresh_token":"rt-2"}""";
        Accept(async stream =>
        {
            if (await Receive(stream))
            {
                await stream.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {body.Length}\r\n\r\n{body}"), Ct);
                await Receive(stream); // the next request on the connection, then closed without an answer
            }
        });
        using HttpClient http = new(new DiscoveryOf($"http://127.0.0.1:{Port}"));
        RakomiClient client = new(new RakomiClientOptions { Issuer = $"http://127.0.0.1:{Port}", ClientId = "client-1", HttpClient = http });

        Assert.Equal("rt-2", await Refresh(client));
        Assert.Equal("rt-2", await Refresh(client)); // lost once on the kept connection, answered on a new one
        Assert.Equal(3, _received.Count);
    }

    [Fact]
    public async Task A_redirect_is_not_followed()
    {
        Accept(async stream =>
        {
            await Receive(stream);
            await stream.WriteAsync("HTTP/1.1 307 Temporary Redirect\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n"u8.ToArray(), Ct);
        });

        Assert.Equal("oauth/server_error", await Refresh("http"));
        Assert.Single(_received);
    }

    /// <summary>Answers discovery of <paramref name="issuer"/> itself and sends every POST over the platform's handler.</summary>
    private sealed class DiscoveryOf(string issuer) : DelegatingHandler(new SocketsHttpHandler { AllowAutoRedirect = false })
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.Method == HttpMethod.Post)
            {
                return base.SendAsync(request, cancellationToken);
            }

            string body = request.RequestUri!.AbsolutePath == "/jwks"
                ? """{"keys":[{"kty":"RSA","kid":"k"}]}"""
                : $$"""{"issuer":"{{issuer}}","authorization_endpoint":"{{issuer}}/a","token_endpoint":"{{issuer}}/token","jwks_uri":"{{issuer}}/jwks","response_types_supported":["code"]}""";
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { RequestMessage = request, Content = new StringContent(body) });
        }
    }
}
