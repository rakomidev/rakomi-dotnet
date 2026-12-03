// SPDX-License-Identifier: MIT
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Rakomi.Tests;

internal sealed class FakeHandler : HttpMessageHandler
{
    private readonly Dictionary<string, Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>>> _routes = new(StringComparer.Ordinal);

    public List<Uri> Requests { get; } = new();

    public FakeHandler Json(string url, string body, HttpStatusCode status = HttpStatusCode.OK)
    {
        _routes[url] = (request, _) => Task.FromResult(new HttpResponseMessage(status)
        {
            RequestMessage = request,
            Content = new StringContent(body, Encoding.UTF8, "application/json"),
        });
        return this;
    }

    public FakeHandler Bytes(string url, byte[] body)
    {
        _routes[url] = (request, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            RequestMessage = request,
            Content = new ByteArrayContent(body),
        });
        return this;
    }

    /// <summary>Answers 200 with a body of <paramref name="size"/> bytes and no Content-Length (chunked).</summary>
    public FakeHandler Unsized(string url, int size)
    {
        _routes[url] = (request, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            RequestMessage = request,
            Content = new UnsizedContent(size),
        });
        return this;
    }

    /// <summary>Answers 200 as a client that followed a redirect to <paramref name="finalUrl"/> would.</summary>
    public FakeHandler Redirected(string url, string finalUrl, string body, HttpStatusCode status = HttpStatusCode.OK)
    {
        _routes[url] = (_, _) => Task.FromResult(new HttpResponseMessage(status)
        {
            RequestMessage = new HttpRequestMessage(HttpMethod.Get, finalUrl),
            Content = new StringContent(body, Encoding.UTF8, "application/json"),
        });
        return this;
    }

    public FakeHandler Route(string url, Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> respond)
    {
        _routes[url] = respond;
        return this;
    }

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Requests.Add(request.RequestUri!);
        return _routes.TryGetValue(request.RequestUri!.AbsoluteUri, out var respond)
            ? respond(request, cancellationToken)
            : Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound) { RequestMessage = request });
    }
}

internal sealed class UnsizedContent : HttpContent
{
    private readonly int _size;

    public UnsizedContent(int size) => _size = size;

    protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
    {
        byte[] chunk = new byte[8192];
        Array.Fill(chunk, (byte)' ');
        for (int written = 0; written < _size; written += chunk.Length)
        {
            await stream.WriteAsync(chunk.AsMemory(0, Math.Min(chunk.Length, _size - written)));
        }
    }

    protected override bool TryComputeLength(out long length)
    {
        length = 0;
        return false;
    }
}

/// <summary>Content whose stream fails while it is read, with the URL in the message.</summary>
internal sealed class FailingContent : HttpContent
{
    private readonly string _url;

    public FailingContent(string url) => _url = url;

    protected override Task<Stream> CreateContentReadStreamAsync() => Task.FromResult<Stream>(new FailingStream(_url));

    protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        => throw new IOException("Unable to read data from the transport connection to " + _url);

    protected override bool TryComputeLength(out long length)
    {
        length = 0;
        return false;
    }

    private sealed class FailingStream : MemoryStream
    {
        private readonly string _url;

        public FailingStream(string url) => _url = url;

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            => throw new IOException("Unable to read data from the transport connection to " + _url);
    }
}

/// <summary>Content whose stream waits for cancellation and then fails with an IOException naming the URL.</summary>
internal sealed class FailingAfterCancellationContent : HttpContent
{
    private readonly string _url;

    public FailingAfterCancellationContent(string url) => _url = url;

    protected override Task<Stream> CreateContentReadStreamAsync() => Task.FromResult<Stream>(new WaitingStream(_url));

    protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        => throw new IOException("Unable to read data from the transport connection to " + _url);

    protected override bool TryComputeLength(out long length)
    {
        length = 0;
        return false;
    }

    private sealed class WaitingStream : MemoryStream
    {
        private readonly string _url;

        public WaitingStream(string url) => _url = url;

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(30), cancellationToken);
            }
            catch (OperationCanceledException)
            {
            }

            throw new IOException("Unable to read data from the transport connection to " + _url);
        }
    }
}

/// <summary>Content whose stream throws the exception <paramref name="failure"/> makes while it is read.</summary>
internal sealed class ThrowingContent : HttpContent
{
    private readonly Func<Exception> _failure;

    public ThrowingContent(Func<Exception> failure) => _failure = failure;

    protected override Task<Stream> CreateContentReadStreamAsync() => Task.FromResult<Stream>(new ThrowingStream(_failure));

    protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) => throw _failure();

    protected override bool TryComputeLength(out long length)
    {
        length = 0;
        return false;
    }

    private sealed class ThrowingStream : MemoryStream
    {
        private readonly Func<Exception> _failure;

        public ThrowingStream(Func<Exception> failure) => _failure = failure;

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            => throw _failure();
    }
}
