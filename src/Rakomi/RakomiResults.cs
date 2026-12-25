// SPDX-License-Identifier: MIT
using System;
using System.Text.Json;

namespace Rakomi;

/// <summary>
/// A new authorization request: redirect the browser to <see cref="Url"/>, and keep <see cref="State"/>,
/// <see cref="Nonce"/> and <see cref="CodeVerifier"/> in the user's session until the callback.
/// </summary>
public sealed class RakomiAuthorizationRequest
{
    internal RakomiAuthorizationRequest()
    {
    }

    /// <summary>The URL to redirect the browser to; use its <see cref="Uri.AbsoluteUri"/>.</summary>
    public required Uri Url { get; init; }

    /// <summary>The <c>state</c> to compare with the one of the callback.</summary>
    public required string State { get; init; }

    /// <summary>The <c>nonce</c> the ID token must carry.</summary>
    public required string Nonce { get; init; }

    /// <summary>The PKCE verifier for the code exchange.</summary>
    public required string CodeVerifier { get; init; }
}

/// <summary>
/// A sign-out at the issuer: redirect the browser to <see cref="Url"/> and compare <see cref="State"/> with the one returned
/// to the post-logout redirect URI.
/// </summary>
public sealed class RakomiEndSessionRequest
{
    internal RakomiEndSessionRequest()
    {
    }

    /// <summary>The URL to redirect the browser to; use its <see cref="Uri.AbsoluteUri"/>.</summary>
    public required Uri Url { get; init; }

    /// <summary>The <c>state</c> to compare with the one returned.</summary>
    public required string State { get; init; }
}

/// <summary>
/// The tokens of a code exchange or a refresh. Store <see cref="RefreshToken"/> before you use <see cref="AccessToken"/>.
/// </summary>
public sealed class RakomiTokenSet
{
    internal RakomiTokenSet()
    {
    }

    /// <summary>The access token.</summary>
    public required string AccessToken { get; init; }

    /// <summary>The token type as the server sent it: <c>Bearer</c> or <c>DPoP</c>, in any case.</summary>
    public required string TokenType { get; init; }

    /// <summary>The lifetime of the access token in seconds, if the server named one.</summary>
    public long? ExpiresIn { get; init; }

    /// <summary>The refresh token, if the server issued one. Always there after a refresh.</summary>
    public string? RefreshToken { get; init; }

    /// <summary>The ID token, if the server issued one. It has been verified.</summary>
    public string? IdToken { get; init; }

    /// <summary>The scope, if the server named it.</summary>
    public string? Scope { get; init; }

    /// <summary>The claims of the verified ID token, if there is one.</summary>
    public JsonElement? IdTokenClaims { get; init; }
}

/// <summary>A verified access token.</summary>
public sealed class RakomiVerifiedAccessToken
{
    internal RakomiVerifiedAccessToken()
    {
    }

    /// <summary>The token's payload.</summary>
    public required JsonElement Claims { get; init; }

    /// <summary>The client the token was issued to (<c>client_id</c>, else <c>azp</c>), if the token names one.</summary>
    public string? ClientId { get; init; }

    /// <summary>
    /// The user (<c>sub</c>); <see langword="null"/> for a machine-to-machine token, whose <c>sub</c> names the client.
    /// </summary>
    public string? UserId { get; init; }

    /// <summary>Whether this is a machine-to-machine token.</summary>
    public bool IsM2M { get; init; }

    /// <summary>Whether the user is a guest, who has no email until the account is claimed.</summary>
    public bool IsAnonymous { get; init; }
}
