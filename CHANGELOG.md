# Changelog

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
