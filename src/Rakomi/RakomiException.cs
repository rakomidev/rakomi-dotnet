// SPDX-License-Identifier: MIT
using System;

namespace Rakomi;

/// <summary>
/// Every failure of this library. <see cref="Code"/> is stable and is what your code compares: <c>namespace/name</c>, for
/// example <c>config/missing_issuer</c>, <c>oauth/invalid_grant</c> or <c>token/expired</c>. The message never holds a
/// client secret, an authorization code, a PKCE verifier or a token.
/// </summary>
/// <remarks>
/// When the authorization server answered, the exception also carries <see cref="Status"/>, <see cref="Error"/> and
/// <see cref="ErrorDescription"/> (RFC 6749, section 5.2), <see cref="RequestId"/> and <see cref="RetryAfterSeconds"/>.
/// </remarks>
public abstract class RakomiException : Exception
{
    private protected RakomiException(string code)
    {
        Code = code;
    }

    private protected RakomiException(string code, string message, Exception? innerException = null)
        : base(message, innerException)
    {
        Code = code;
    }

    /// <summary>The stable code of the failure.</summary>
    public string Code { get; }

    /// <summary>The HTTP status of the answer, if there was one.</summary>
    public int? Status { get; internal init; }

    /// <summary>The <c>error</c> member of the answer, if there was one.</summary>
    public string? Error { get; internal init; }

    /// <summary>The <c>error_description</c> member of the answer, if there was one.</summary>
    public string? ErrorDescription { get; internal init; }

    /// <summary>The <c>X-Request-Id</c> header of the answer, or its <c>request_id</c> member.</summary>
    public string? RequestId { get; internal init; }

    /// <summary>The <c>Retry-After</c> header of the answer in seconds, at most 120.</summary>
    public int? RetryAfterSeconds { get; internal init; }
}

/// <summary>A missing or invalid option (<c>config/…</c>), thrown before the request it concerns is sent.</summary>
public sealed class RakomiConfigurationException : RakomiException
{
    internal RakomiConfigurationException(string message, string code = "config/invalid_option")
        : base(code, message)
    {
    }
}

/// <summary>The state returned to the redirect URI is not the one kept for this sign-in (<c>state/mismatch</c>).</summary>
public sealed class RakomiStateMismatchException : RakomiException
{
    internal RakomiStateMismatchException()
        : base("state/mismatch", "The state of the callback is not the one kept for this sign-in.")
    {
    }
}

/// <summary>
/// The authorization server refused a request, sent an answer that cannot be used, or did not answer (<c>oauth/…</c>).
/// </summary>
public sealed class RakomiOAuthException : RakomiException
{
    internal RakomiOAuthException(string message, string code)
        : base(code, message)
    {
    }
}

/// <summary>
/// The outcome of a refresh is unknown (<c>auth/refresh_outcome_unknown</c>): the server may have rotated the refresh token
/// and its answer was lost. End the session and sign the user in again; never present that refresh token again.
/// </summary>
public sealed class RakomiRefreshOutcomeUnknownException : RakomiException
{
    internal RakomiRefreshOutcomeUnknownException()
        : base(
            "auth/refresh_outcome_unknown",
            "The outcome of the refresh is unknown: end the session and never present this refresh token again.")
    {
    }
}

/// <summary>A token failed verification (<c>token/…</c>, <c>jwks/…</c> or <c>auth/environment_mismatch</c>).</summary>
public sealed class RakomiTokenException : RakomiException
{
    internal RakomiTokenException(string message, string code = "token/malformed")
        : base(code, message)
    {
    }
}

/// <summary>
/// Thrown by an <see cref="System.Net.Http.HttpMessageHandler"/> of yours when it read the request but certainly did not
/// send it: a refresh token is then still good. You need it only for a handler that reads the content of a request before
/// it connects; for any other, the client sees by itself that the content was never read.
/// </summary>
public sealed class RakomiRequestNotSentException : Exception
{
    /// <summary>Creates the exception.</summary>
    public RakomiRequestNotSentException()
        : base("The request was not sent.")
    {
    }

    /// <summary>Creates the exception with a message, which the client does not show.</summary>
    public RakomiRequestNotSentException(string message)
        : base(message)
    {
    }

    /// <summary>Creates the exception with a message and a cause, which the client does not show.</summary>
    public RakomiRequestNotSentException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
