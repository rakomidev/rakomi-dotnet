// SPDX-License-Identifier: MIT
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Threading;
using System.Threading.Tasks;

namespace Rakomi;

/// <summary>
/// The form of one request to the token or revocation endpoint. It knows whether anything asked for it, and gives itself
/// once only, unless a handler buffered it (read it as a string, for example) before it was sent:
/// <list type="bullet">
/// <item>the code or the token of the request is in the content alone, and a server cannot act on a request whose content
/// it did not get, so a request whose content was never asked for was certainly not sent, whatever failed (name lookup,
/// connect, TLS);</item>
/// <item>a handler that would send the request again on its own gets an exception instead: a refresh token is never
/// presented again behind the client's back.</item>
/// </list>
/// </summary>
internal sealed class FormRequestContent : HttpContent
{
    private const int Idle = 0;
    private const int Started = 1;
    private const int GivenUp = 2;

    private readonly byte[] _form;
    private int _state = Idle;

    public FormRequestContent(byte[] form)
    {
        _form = form;
        Headers.ContentType = new MediaTypeHeaderValue("application/x-www-form-urlencoded");
    }

    /// <summary>True when the content was not asked for; from then on it is never given.</summary>
    public bool GiveUp() => Interlocked.CompareExchange(ref _state, GivenUp, Idle) != Started;

    private void Start()
    {
        if (Interlocked.CompareExchange(ref _state, Started, Idle) != Idle)
        {
            throw new IOException("The request is sent once only.");
        }
    }

    protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        => SerializeToStreamAsync(stream, context, CancellationToken.None);

    protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context, CancellationToken cancellationToken)
    {
        Start();
        return stream.WriteAsync(_form, cancellationToken).AsTask();
    }

    protected override void SerializeToStream(Stream stream, TransportContext? context, CancellationToken cancellationToken)
    {
        Start();
        stream.Write(_form);
    }

    protected override bool TryComputeLength(out long length)
    {
        length = _form.Length;
        return true;
    }
}
