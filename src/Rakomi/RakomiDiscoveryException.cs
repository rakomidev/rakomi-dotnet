// SPDX-License-Identifier: MIT
using System;
using System.Net;

namespace Rakomi;

/// <summary>
/// Thrown when discovery fails: the issuer or a published URL is not acceptable (HTTPS, or HTTP on a loopback issuer),
/// a request fails, redirects, answers with a status other than 200 or the call times out, or a document is not a valid
/// JSON object, names another issuer, lacks a required member, has a member of the wrong type or names an endpoint on
/// another origin. <see cref="RakomiException.Code"/> is <c>discovery/…</c>, or <c>config/…</c> for an issuer that cannot
/// be used.
/// </summary>
public sealed class RakomiDiscoveryException : RakomiException
{
    private const string DefaultCode = "discovery/failed";

    /// <summary>Creates the exception with a message.</summary>
    public RakomiDiscoveryException(string message)
        : base(DefaultCode, message)
    {
    }

    /// <summary>Creates the exception with a message and the exception that caused it.</summary>
    public RakomiDiscoveryException(string message, Exception innerException)
        : base(DefaultCode, message, innerException)
    {
    }

    /// <summary>Creates the exception for an HTTP response with a non-success status code.</summary>
    public RakomiDiscoveryException(string message, HttpStatusCode statusCode)
        : this(message, DefaultCode, statusCode)
    {
    }

    /// <summary>Creates the exception without a message.</summary>
    public RakomiDiscoveryException()
        : base(DefaultCode)
    {
    }

    internal RakomiDiscoveryException(string message, string code, HttpStatusCode? statusCode = null)
        : base(code, message)
    {
        StatusCode = statusCode;
        Status = (int?)statusCode;
    }

    /// <summary>The HTTP status code when the failure was a non-success response; otherwise <see langword="null"/>.</summary>
    public HttpStatusCode? StatusCode { get; }

    /// <summary>A new exception with the same message, code and status, for another call the same failure answers.</summary>
    internal RakomiDiscoveryException Again() => new(Message, Code, StatusCode);
}
