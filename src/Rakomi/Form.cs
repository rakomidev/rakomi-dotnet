// SPDX-License-Identifier: MIT
using System;
using System.Collections.Generic;
using System.Net;
using System.Text;

namespace Rakomi;

/// <summary>Parameters in their order, encoded as <c>application/x-www-form-urlencoded</c>.</summary>
internal sealed class Form : List<KeyValuePair<string, string>>
{
    public Form()
    {
    }

    public Form(Form other)
        : base(other)
    {
    }

    public static string Encode(string text) => WebUtility.UrlEncode(text);

    public static string Decode(string text) => WebUtility.UrlDecode(text);

    public void Add(string name, string value) => Add(KeyValuePair.Create(name, value));

    public byte[] ToBytes() => Encoding.ASCII.GetBytes(ToString());

    /// <summary>The URL with its own query kept and these parameters appended.</summary>
    public Uri AppendedTo(Uri endpoint)
    {
        string url = endpoint.OriginalString.Split('#', 2)[0];
        string separator = !url.Contains('?', StringComparison.Ordinal) ? "?" : url.EndsWith('?') || url.EndsWith('&') ? string.Empty : "&";
        return new Uri(url + separator + ToString(), UriKind.Absolute);
    }

    public override string ToString()
    {
        StringBuilder text = new();
        foreach ((string name, string value) in this)
        {
            text.Append(text.Length == 0 ? string.Empty : "&").Append(Encode(name)).Append('=').Append(Encode(value));
        }

        return text.ToString();
    }
}
