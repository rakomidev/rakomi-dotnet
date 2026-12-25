// SPDX-License-Identifier: MIT
using System;
using System.Net.Http;

namespace Rakomi;

/// <summary>The options of a <see cref="RakomiClient"/>, read once when it is built.</summary>
public sealed class RakomiClientOptions
{
    /// <summary>
    /// Required, no default: the exact <c>iss</c> of the environment whose users sign in or whose tokens you accept. An
    /// absolute HTTPS URL (plain HTTP only on <c>localhost</c>, <c>127.0.0.1</c> or <c>[::1]</c>) without user information,
    /// query or fragment. Compared character for character, never normalised.
    /// </summary>
    public string? Issuer { get; set; }

    /// <summary>Needed by every operation but discovery and access-token verification.</summary>
    public string? ClientId { get; set; }

    /// <summary>The secret of a confidential client. Without one the client is public.</summary>
    public string? ClientSecret { get; set; }

    /// <summary><c>client_secret_basic</c> (the default with a secret) or <c>client_secret_post</c>.</summary>
    public string? ClientAuthMethod { get; set; }

    /// <summary>
    /// The client the requests go through; by default one shared by every <see cref="RakomiClient"/>. One of your own must
    /// not follow redirects (a followed one can send a client secret or a token to another host) and not send a POST again on
    /// its own: a refresh token sent again looks like a stolen one. It is not disposed.
    /// </summary>
    public HttpClient? HttpClient { get; set; }

    /// <summary>
    /// The time one request may take in all, and one read of the metadata document with its key set. Default 10 seconds. A
    /// refresh request takes at most 6, so that its one retry still fits the time the server keeps a rotation whose answer
    /// was lost.
    /// </summary>
    public TimeSpan Timeout { get; set; } = RakomiDiscovery.DefaultTimeout;

    /// <summary>The clock skew accepted on <c>exp</c>, <c>nbf</c> and <c>iat</c>: 30 seconds, kept within 0 to 120.</summary>
    public TimeSpan ClockTolerance { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>The source of the current time; default <see cref="TimeProvider.System"/>.</summary>
    public TimeProvider? TimeProvider { get; set; }

    /// <summary>
    /// Receives a warning when a token of a dropped answer could not be revoked, or when the keys could not be read again
    /// and the ones kept are used. Default <see cref="System.Diagnostics.Trace.TraceWarning(string)"/>.
    /// </summary>
    public Action<string>? OnWarning { get; set; }
}
