# Changelog

## Unreleased

The full sign-in flow: `RakomiClient`. Breaking for `RakomiDiscovery`: endpoints on another origin and a key set that
carries `oth` are refused.

- `RakomiClient` with `DiscoverAsync`, `BuildAuthorizationRequestAsync` (PKCE S256, state, nonce), `ValidateCallbackAsync`
  (constant-time state, RFC 9207 `iss`), `ExchangeCodeAsync` (ID token verification with the nonce), `RefreshTokenAsync`
  (rotation required; one immediate retry of a lost answer, then `auth/refresh_outcome_unknown`; a request that was never
  sent keeps its token; concurrent calls with one token share one request), `RevokeTokenAsync` (RFC 7009),
  `BuildEndSessionUrlAsync` and `VerifyAccessTokenAsync` (RS256, PS256, ES256; the key's own algorithm; exact `iss`; `aud`;
  `typ` `at+jwt`).
- Every failure is a `RakomiException` with a stable `Code`. `RakomiDiscoveryException` is one of them; its messages,
  constructors and `StatusCode` are as before.
- Breaking: `RakomiDiscovery.DiscoverAsync` refuses a document whose `jwks_uri` or any `*_endpoint` other than
  `authorization_endpoint` and `end_session_endpoint` is not on the origin (scheme, host, port) the document was read
  from, so a client secret, a code or a token never goes to another host.
- Breaking: a JSON Web Key Set in which a key carries the `oth` member (the private other-primes information of a
  multi-prime RSA key, RFC 7518 section 6.3.2.7) is refused with a `RakomiDiscoveryException`, like one that carries
  `d`, `p`, `q`, `dp`, `dq`, `qi` or `k`. Before, such a set was returned as it was.
- The shared `HttpClient` keeps no cookies.

## 0.2.5

Security: the deadline is never a fall-through, and a handler's cancellation exception is never passed on.

- When the timeout passes while the caller's `HttpClient` answers a discovery URL normally (a status other than 200, a
  body over the size limit, a redirect), discovery now ends with the timeout `RakomiDiscoveryException`. Before, it
  moved on to the next discovery URL; for the last discovery URL it is the timeout too, not the last failure.
- The same holds for the `jwks_uri`: a status other than 200 or a body over the size limit after the timeout passed
  is the timeout error; before, it was reported as the key set error.
- On the caller's cancellation `DiscoverAsync` throws its own `OperationCanceledException` (with the caller's token
  and no `InnerException`); before, an `OperationCanceledException` a handler threw passed through as it was, with
  its message and inner exception, which can name the URL or its host.
- Tests: the exact message of an oversize or failed body read (no part of the URL in it), and an
  `OutOfMemoryException` while a body is read is not caught.

## 0.2.4

Security: a timeout or cancellation never carries or turns into the exception a handler threw.

- The `RakomiDiscoveryException` for the discovery timeout no longer carries the `OperationCanceledException` as
  `InnerException`; an exception a handler throws when it is aborted can name the `jwks_uri` host.
- A request or body read that fails with an exception other than `OperationCanceledException` after the call was
  cancelled or its timeout passed (a custom handler or stream that throws something else when aborted) now ends as the
  caller's cancellation (`OperationCanceledException`) or as the timeout. Before, it was reported as a failed request,
  and for a discovery URL it moved on to the next one.
- Fatal exceptions (`OutOfMemoryException`, `AccessViolationException`) thrown by the client or its handler are no
  longer turned into a `RakomiDiscoveryException`.
- Tests: an exception from the caller's handler is never shown in the message (only the `HttpRequestError` of an
  `HttpRequestException` is named), and a discovery URL that fails after the timeout does not move on to the next one.

## 0.2.3

Security: discovery errors never carry the client's exception, and messages escape unassigned and private use characters.

- A failed request or body read for a discovery URL no longer carries the `HttpRequestException` (or any other
  exception the `HttpClient` or its handler threw) as `InnerException`; its message can name the URL, its host or its
  authority. The message names the `HttpRequestError` of an `HttpRequestException` instead, as it already did for the
  `jwks_uri`. An exception other than `HttpRequestException` thrown by the handler, or while the body is read, is now a
  `RakomiDiscoveryException` too (a discovery URL that fails this way moves on to the next one); it used to escape
  `DiscoverAsync` as it was. Cancellation and the timeout are unchanged.
- Error messages also escape code points unassigned in the runtime's Unicode tables (category Cn, such as U+0378) and
  private use characters (category Co, such as U+E000).
- Tests now pin the order and edges of the pre-parse scan, shared by every Rakomi SDK: a body that is not valid UTF-8
  moves on to the next discovery URL before it is scanned, also when it starts as a too deep object or holds an
  unpaired surrogate escape; only JSON whitespace (space, tab, CR, LF) may precede the `{` of a body that starts as an
  object; closing brackets at depth zero do not lower the depth count.

## 0.2.2

Security: error messages never carry raw control characters or the key set host.

- Issuers, URLs and member names in error messages escape every character of the Unicode categories Cc, Cf, Zl and Zp
  (DEL, NEL, C1 controls, bidirectional controls such as U+202E, U+2028 and U+2029). Before, the bidirectional and
  other format characters were shown as they were.
- An error for a document that is not valid JSON no longer carries the parser's `JsonException`, whose message quotes
  the document; it gives the line and byte position instead.
- A failed request for the `jwks_uri` no longer carries the `HttpRequestException`, whose message can name the host
  read from the document; the message names its `HttpRequestError` instead. Discovery URL failures keep it.
- Breaking: a discovery document that starts as a JSON object and nests more than 64 levels deep stops discovery even
  when it is also malformed, as in the Rust SDK. It used to move on to the next discovery URL. A deep array still
  moves on.
- A discovery document or key set that starts as a JSON object and holds a `\u` escape of an unpaired UTF-16
  surrogate (such as `"\ud800"`) stops discovery with a `RakomiDiscoveryException`. Before, reading such a member
  threw an `InvalidOperationException` out of `DiscoverAsync`. A body that is not valid UTF-8 still moves on.

## 0.2.1

Security: discovery error messages and documents nested too deeply.

- Breaking: a discovery document whose root is a JSON object nested deeper than the JSON reader allows (64 levels) now
  stops discovery, like any other document that is a JSON object. It used to move on to the next discovery URL.
- The names of document members in error messages are quoted, escaped and cut to 80 characters, like the issuer.
- Tests: the document `issuer` is checked before any other member; `127.0.0.1.evil.com` and `[::ffff:127.0.0.1]` are
  not loopback hosts, so plain HTTP is refused for them. Only `localhost`, `127.0.0.1` and `[::1]` are loopback; the
  rest of 127.0.0.0/8 is deliberately not.

## 0.2.0

Security: discovery refuses a redirect whatever `HttpClient` is passed, and checks every endpoint URL a document
publishes.

- Breaking: a response that an `HttpClient` passed to `DiscoverAsync` obtained by following a redirect is refused,
  also when the redirect target is another HTTPS URL. Before, only the scheme of the final URL was checked. Pass a
  client that does not follow redirects; the shared client used by `DiscoverAsync(issuer)` never follows them.
- Breaking: a response must have status 200. Other success statuses (for example 203 or 204) used to be read.
- Breaking: a discovery document that is valid JSON but not a JSON object now moves on to the next discovery URL, like
  a document that cannot be fetched or parsed. It used to stop discovery. A document that is not valid UTF-8 is
  treated the same way.
- Breaking: in a document that is a JSON object, the `issuer` member is checked first; any failed check stops
  discovery without trying the next URL.
- Breaking: `jwks_uri` and every member whose name ends in `_endpoint` must be an absolute HTTPS URL without user
  information, not only the members this package models. The `*_supported` lists it reads must be arrays of strings.
  A member set to JSON `null` or to an empty string is refused instead of being read as absent.
- Plain HTTP is accepted for an issuer on `localhost`, `127.0.0.1` or `[::1]`, for local development, and then only
  for document URLs on one of those hosts. Other forms of these hosts (`localhost.`, `[0:0:0:0:0:0:0:1]`) are refused.
- Error messages never show user information or a URL read from a document; an issuer is shown cut to 80 characters.
