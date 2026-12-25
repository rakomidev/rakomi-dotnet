// SPDX-License-Identifier: MIT
using System;
using System.Collections.Generic;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Unicode;

namespace Rakomi;

/// <summary>A decoded compact JWS: its header and payload, the signing input and the raw signature.</summary>
internal sealed class Jws
{
    private Jws(JsonElement header, JsonElement payload, byte[] input, byte[] signature)
    {
        Header = header;
        Payload = payload;
        Input = input;
        Signature = signature;
    }

    public JsonElement Header { get; }

    public JsonElement Payload { get; }

    public byte[] Input { get; }

    public byte[] Signature { get; }

    public static Jws Decode(string token)
    {
        string[] parts = token.Split('.', 4);
        if (parts.Length != 3
            || Base64Url.Decode(parts[0]) is not byte[] header || Json.Object(header) is not JsonElement headerObject
            || Base64Url.Decode(parts[1]) is not byte[] payload || Json.Object(payload) is not JsonElement payloadObject
            || Base64Url.Decode(parts[2]) is not byte[] signature)
        {
            throw new RakomiTokenException("The token is not a compact JWS.");
        }

        return new Jws(headerObject, payloadObject, Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]), signature);
    }
}

/// <summary>base64url without padding (RFC 7515, section 2).</summary>
internal static class Base64Url
{
    public static string Encode(ReadOnlySpan<byte> bytes)
        => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    /// <summary>Strict: no other character and no stray bits; null for anything else.</summary>
    public static byte[]? Decode(string text)
    {
        foreach (char c in text)
        {
            if (!char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_'))
            {
                return null;
            }
        }

        string padded = text.Replace('-', '+').Replace('_', '/') + new string('=', (4 - (text.Length % 4)) % 4);
        byte[] bytes = new byte[padded.Length / 4 * 3];
        return Convert.TryFromBase64String(padded, bytes, out int written)
            && string.Equals(Encode(bytes.AsSpan(0, written)), text, StringComparison.Ordinal)
            ? bytes[..written]
            : null;
    }
}

/// <summary>Reading of JSON this library did not write.</summary>
internal static class Json
{
    /// <summary>
    /// The JSON object in <paramref name="body"/>, or null when it is not one, is not UTF-8, nests more than 64 levels deep
    /// or holds an unpaired surrogate escape (whose strings could not be read).
    /// </summary>
    public static JsonElement? Object(byte[] body)
    {
        if (!Utf8.IsValid(body) || RakomiDiscovery.Refusal(body) is not null)
        {
            return null;
        }

        try
        {
            using JsonDocument document = JsonDocument.Parse(body);
            return document.RootElement.ValueKind == JsonValueKind.Object ? document.RootElement.Clone() : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    /// <summary>The member, or null when it is absent or null.</summary>
    public static JsonElement? Member(JsonElement obj, string name)
        => obj.TryGetProperty(name, out JsonElement value) && value.ValueKind != JsonValueKind.Null ? value : null;

    /// <summary>The member when it is a string that is not empty, else null.</summary>
    public static string? Text(JsonElement obj, string name)
        => Member(obj, name) is { ValueKind: JsonValueKind.String } value && value.GetString() is { Length: > 0 } text ? text : null;

    public static bool IsTrue(JsonElement obj, string name)
        => obj.TryGetProperty(name, out JsonElement value) && value.ValueKind == JsonValueKind.True;
}

/// <summary>
/// The keys of an issuer this library verifies with: a <c>kid</c>, <c>use</c> absent or <c>sig</c>, an allowed <c>alg</c>, and
/// the key type of that alg (RSA of at least 2048 bits with an odd exponent of at least 65537 for RS256 and PS256, EC P-256
/// for ES256). The algorithm is always the key's own; the token's header only has to name the same one.
/// </summary>
internal sealed class SigningKey
{
    private const int MinRsaBits = 2048;

    private readonly RSAParameters? _rsa;
    private readonly ECParameters? _ec;

    private SigningKey(string algorithm, RSAParameters? rsa, ECParameters? ec)
    {
        Algorithm = algorithm;
        _rsa = rsa;
        _ec = ec;
    }

    public string Algorithm { get; }

    public static bool IsAllowed(string? algorithm) => algorithm is "RS256" or "PS256" or "ES256";

    /// <summary>The usable key with this kid, or null.</summary>
    public static SigningKey? Find(IReadOnlyList<RakomiJsonWebKey> keys, string kid)
    {
        foreach (RakomiJsonWebKey key in keys)
        {
            if (string.Equals(key.KeyId, kid, StringComparison.Ordinal))
            {
                return From(key);
            }
        }

        return null;
    }

    private static SigningKey? From(RakomiJsonWebKey key)
    {
        if (key.Use is not (null or "sig") || !IsAllowed(key.Algorithm))
        {
            return null;
        }

        if (key.Algorithm == "ES256")
        {
            if (key.KeyType != "EC" || key.Curve != "P-256" || key.X is null || key.Y is null
                || Base64Url.Decode(key.X) is not { Length: 32 } x || Base64Url.Decode(key.Y) is not { Length: 32 } y)
            {
                return null;
            }

            return Readable(new SigningKey(
                key.Algorithm,
                null,
                new ECParameters { Curve = ECCurve.NamedCurves.nistP256, Q = new ECPoint { X = x, Y = y } }));
        }

        if (key.KeyType != "RSA" || key.Modulus is null || key.Exponent is null
            || Base64Url.Decode(key.Modulus) is not byte[] n || Base64Url.Decode(key.Exponent) is not byte[] e)
        {
            return null;
        }

        n = n.AsSpan().TrimStart((byte)0).ToArray();
        e = e.AsSpan().TrimStart((byte)0).ToArray();
        if (n.Length == 0 || e.Length == 0 || (e[^1] & 1) == 0
            || ((n.Length - 1) * 8) + BitOperations.Log2(n[0]) + 1 < MinRsaBits
            // At least 65537 (NIST SP 800-56B Rev. 2, section 6.2): four bytes and more are above it.
            || (e.Length < 4 && (e.Length < 3 || ((e[0] << 16) | (e[1] << 8) | e[2]) < 65537)))
        {
            return null;
        }

        return Readable(new SigningKey(key.Algorithm!, new RSAParameters { Modulus = n, Exponent = e }, null));
    }

    /// <summary>The key when the platform can read it (a point that is not on the curve cannot be), else null.</summary>
    private static SigningKey? Readable(SigningKey key)
    {
        try
        {
            using AsymmetricAlgorithm algorithm = key._rsa is RSAParameters rsa ? RSA.Create(rsa) : ECDsa.Create(key._ec!.Value);
            return key;
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    public bool Verifies(byte[] input, byte[] signature)
    {
        try
        {
            if (_ec is ECParameters ec)
            {
                using ECDsa ecdsa = ECDsa.Create(ec);
                return signature.Length == 64
                    && ecdsa.VerifyData(input, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            }

            using RSA rsa = RSA.Create(_rsa!.Value);
            byte[] modulus = _rsa.Value.Modulus!;

            // The signature is a number below the modulus (RFC 8017, section 5.2.2, step 1); not every platform checks it.
            return signature.Length == modulus.Length
                && signature.AsSpan().SequenceCompareTo(modulus) < 0
                && rsa.VerifyData(
                    input,
                    signature,
                    HashAlgorithmName.SHA256,
                    Algorithm == "PS256" ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }
}
