// SPDX-License-Identifier: MIT
using System;

namespace Rakomi;

/// <summary>
/// The shapes of a redirect URI and a post-logout redirect URI a Rakomi OAuth client can register, checked before a value
/// is put in a URL, so a refused value fails at the call site with its reason instead of on an error page: https with a
/// host; http only on a loopback host (RFC 8252, sections 7.3 and 8.3); a private-use scheme in reverse-DNS form (RFC 8252,
/// section 7.1) with a host or a path beyond "/", outside the script and local-resource schemes and the namespaces of
/// operating-system and browser vendors; never a fragment (RFC 6749, section 3.1.2) and never a "*". Whether a client
/// registered the exact value is decided by the server.
/// </summary>
internal static class RedirectUriShape
{
    private static readonly string[] LoopbackHosts = { "127.0.0.1", "[::1]", "localhost" };

    private static readonly string[] DeniedSchemes =
    {
        "javascript", "data", "file", "blob", "about", "vbscript", "intent", "filesystem", "chrome", "ms-appx", "ms-appx-web",
    };

    private static readonly string[] VendorNamespaces =
    {
        "apple", "com.apple", "microsoft", "com.microsoft", "windows", "com.windows", "google", "com.google", "android",
        "com.android", "chrome", "org.chromium", "mozilla", "org.mozilla",
    };

    private static readonly string[] VendorLabelPrefixes = { "ms-", "x-apple", "android-" };

    /// <summary>The reason <paramref name="uri"/> cannot be registered, or null when its shape can.</summary>
    public static string? Error(string uri)
    {
        if (uri.Length == 0)
        {
            return "is not a valid URL";
        }

        foreach (char c in uri)
        {
            if (char.IsWhiteSpace(c) || char.IsControl(c))
            {
                return "is not a valid URL";
            }
        }

        if (uri.Contains('#', StringComparison.Ordinal))
        {
            return "must not carry a fragment";
        }

        if (uri.Contains('*', StringComparison.Ordinal))
        {
            return "must not carry a wildcard";
        }

        int colon = uri.IndexOf(':', StringComparison.Ordinal);
        if (colon < 1 || !Uri.CheckSchemeName(uri[..colon]))
        {
            return "is not a valid URL";
        }

        string scheme = uri[..colon].ToLowerInvariant();
        string rest = uri[(colon + 1)..];
        string authority = string.Empty;
        string path = rest;
        if (rest.StartsWith("//", StringComparison.Ordinal))
        {
            int end = rest.AsSpan(2).IndexOfAny('/', '?');
            authority = end < 0 ? rest[2..] : rest.Substring(2, end);
            path = rest[(2 + authority.Length)..];
        }

        if (scheme is "https" or "http")
        {
            return WebError(scheme, authority);
        }

        if (!scheme.Contains('.', StringComparison.Ordinal))
        {
            return "with a private-use scheme must use a reverse-DNS name, e.g. com.example.app";
        }

        if (Array.IndexOf(DeniedSchemes, scheme) >= 0)
        {
            return "has a scheme that is not allowed";
        }

        if (IsVendorScheme(scheme))
        {
            return "has a scheme that belongs to an operating-system or browser vendor";
        }

        path = path.Split('?', 2)[0];
        return authority.Length > 0 || path is not ("" or "/") ? null : "must carry a host or a path beyond \"/\"";
    }

    private static string? WebError(string scheme, string authority)
    {
        int colon = authority.LastIndexOf(':');
        bool port = colon >= 0 && !authority.AsSpan(colon + 1).ContainsAnyExceptInRange('0', '9');
        string host = port ? authority[..colon] : authority;
        if (host.Length == 0 || authority.Contains('@', StringComparison.Ordinal) || authority.Contains('\\', StringComparison.Ordinal))
        {
            return "is not a valid URL";
        }

        return scheme == "https" || Array.IndexOf(LoopbackHosts, host.ToLowerInvariant()) >= 0
            ? null
            : "must use https (http only on 127.0.0.1, [::1] or localhost)";
    }

    private static bool IsVendorScheme(string scheme)
    {
        foreach (string ns in VendorNamespaces)
        {
            if (scheme == ns || scheme.StartsWith(ns + ".", StringComparison.Ordinal))
            {
                return true;
            }
        }

        foreach (string prefix in VendorLabelPrefixes)
        {
            if (scheme.StartsWith(prefix, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }
}
