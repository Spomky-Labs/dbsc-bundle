# Protocol and endpoints

The bundle implements the server side of DBSC. The browser performs the cryptography; the server
emits one header and answers two endpoints. Header names follow the current specification
(`Secure-Session-*` and `Sec-Secure-Session-*`, as shipped by Chrome); they are exposed as
constants on `SpomkyLabs\DbscBundle\Http\SecureSessionHeaders`.

## 1. Registration header (at login)

When a login passport carries a `DeviceBoundSessionBadge` (see
[Additive mode](additive-mode.md#opting-in-the-badge-and-its-conditions)), the bundle adds a header to the response:

```
Secure-Session-Registration: (ES256 RS256);challenge="<value>";path="/dbsc/main/register"
```

It lists the accepted algorithms, a single-use challenge and the registration path. The header is
emitted only when the badge is present, never on a device-bound re-authentication, so
registration is not re-triggered on every request. A browser that does not understand the header
ignores it.

If the `DeviceBoundSessionBadge` carries an application-defined `authorization` value, it is added
as an `authorization="<value>"` parameter:

```
Secure-Session-Registration: (ES256 RS256);challenge="<value>";path="/dbsc/main/register";authorization="<opaque>"
```

The browser must echo it back, unchanged, in the registration proof (an `authorization` claim). The
server checks it matches the value bound to the challenge and rejects the proof otherwise. Use it to
tie a registration to something only your backend can vouch for. Set it from your authenticator:

```php
$passport->addBadge((new DeviceBoundSessionBadge())->enable()->setAuthorization($value));
```

## 2. Registration endpoint

```
POST /dbsc/main/register
Secure-Session-Response: <JWS>
```

The browser sends the proof in the `Secure-Session-Response` header (the request body is empty, and
the bundle never reads a proof from it).
It is a JWS with `typ: dbsc+jwt`, signed by the freshly generated device key, whose public part it
embeds in a `jwk` protected header (an earlier revision of the specification used a `key` payload
claim, still accepted as a fallback). The `jti` claim carries the challenge from the registration header.

The server verifies the signature against the embedded key (proof of possession) and, when the
proof carries an `aud` claim, checks it matches the endpoint URL the request was sent to (a missing
claim is tolerated, since the single-use challenge already binds the proof to its context, unless
the firewall sets [`require_audience`](configuration.md#require_audience)). That URL is built from
the firewall's [`origin`](configuration.md#origin), or from the request host when it is not set. It then
consumes the challenge, records the binding (session identifier, public key, the authenticated user,
the digest of a rotating cookie token) and responds as shown below.

Registration is only granted to the interactive login that just happened:

- the request must be authenticated, and not by a remembered credential (remember-me or a
  device-bound cookie); otherwise it is refused with a `401`;
- the challenge must be the one issued in the registration header at the login of that same user.
  A challenge issued for another user, or by the refresh endpoint, is rejected.

An authenticated session alone, for example a copied session cookie, is therefore not enough to
bind a device key. Of the embedded key, only the public members of a supported key type (`EC`,
`RSA`, `OKP`) are kept; an RSA key shorter than 2048 bits is refused.


```
HTTP/1.1 200 OK
Set-Cookie: dbsc_session=<token>; Max-Age=600; Path=/; Secure; HttpOnly; SameSite=Lax

{
  "session_identifier": "<opaque id>",
  "refresh_url": "/dbsc/main/refresh",
  "scope": {
    "origin": "https://example.com",
    "include_site": false,
    "scope_specification": [
      { "type": "include", "domain": "example.com", "path": "/" }
    ]
  },
  "credentials": [
    { "type": "cookie", "name": "dbsc_session", "attributes": "Path=/; Secure; HttpOnly; SameSite=Lax" }
  ]
}
```

## 3. Refresh endpoint

When the bound cookie nears expiry the browser calls the refresh endpoint. The exchange is two
steps: a challenge, then a signed proof.

First request, without a proof:

```
POST /dbsc/main/refresh
Sec-Secure-Session-Id: <session_identifier>
```

The server answers with a fresh challenge. The status is `403` (a `4xx` other than `403` would make
the browser terminate the session), and the challenge carries the session id in an `id` parameter:

```
HTTP/1.1 403 Forbidden
Secure-Session-Challenge: "<value>";id="<session_identifier>"
```

Second request, with the signed challenge:

```
POST /dbsc/main/refresh
Sec-Secure-Session-Id: <session_identifier>
Secure-Session-Response: <JWS>
```

The server verifies the signature against the stored public key, consumes the challenge, rotates
the cookie token and responds with the same session configuration document and a new
`Set-Cookie`. The browser then resumes the request it had deferred.

### Pre-provisioned challenges

The browser caches a `Secure-Session-Challenge` received on *any* response for the session named
in its `id` parameter and, on the next refresh, signs it right away instead of sending the unsigned
first request. With `preprovision_challenge: true` the bundle attaches the next challenge to every
successful registration and refresh response, so a refresh costs a single request:

```
HTTP/1.1 200 OK
Set-Cookie: dbsc_session=<token>; Max-Age=600; Path=/; Secure; HttpOnly; SameSite=Lax
Secure-Session-Challenge: "<next value>";id="<session_identifier>"

{ ...session configuration... }
```

The browser only uses the cached challenge once the cookie expires, so these challenges are issued
with a lifetime of `cookie.lifetime + challenge_ttl` seconds (instead of `challenge_ttl`) and stay in
the challenge store that long; a browser that lost its cached challenge simply falls back to the
`403` path above. It is off by default because it grows the challenge store by one entry per active
session.

An invalid or stale proof is answered with a fresh challenge (`403`) so the browser retries. A
challenge is only ever issued for a session that has a live binding, and only accepted for the
session it was issued for; a request naming an unknown session gets no challenge and is terminated
straight away. A presented challenge is removed from the store before anything else is checked, so
it can never be presented twice, even concurrently. Registration and refresh challenges are distinct:
one is never accepted in place of the other. With a
[`challenge_limiter`](configuration.md#challenge_limiter), a session that asks for challenges too
fast gets a `429` with a `Retry-After` header instead.

Termination comes in two flavours. An **unknown** session (revoked, or cleaned up at logout) is
answered with a terminating `4xx` (`401`): the browser ends the session and stops refreshing, and
the existence of the session id is not confirmed. An **expired** session (its durable
`session_lifetime` elapsed) is ended gracefully instead, with a `200` carrying a `continue: false`
document and a cleared bound cookie, the spec's deliberate "this session is over" signal. Either
way the device is signed out even though it still holds the device key, because the server no longer
issues a fresh cookie for it.

### Responses at a glance

| Endpoint | Situation | Response |
| --- | --- | --- |
| register | Proof accepted | `200`, session configuration, bound cookie |
| register | Not authenticated, or authenticated by a remembered credential | `401` `authentication_required` |
| register | Proof or challenge rejected | `400` `registration_failed` |
| refresh | No `Sec-Secure-Session-Id` header | `400` `missing_session_id` |
| refresh | No proof, or proof rejected, for a live session | `403` with `Secure-Session-Challenge` |
| refresh | Proof accepted | `200`, session configuration, rotated bound cookie |
| refresh | Unknown or revoked session | `401` `session_terminated` |
| refresh | `session_lifetime` elapsed | `200` `{"continue": false}`, cleared cookie |
| refresh | Challenge limiter exhausted | `429` `too_many_requests` with `Retry-After` |

Rejections are logged with their reason (warning level); the response never says why a proof was
refused.

## Federated sessions (key sharing)

A relying party (RP) can ask the browser to bind its session to the device key already held for a
session on a provider (SP), so a federated login yields one device key per device rather than one
per site. The RP names the provider session in its registration header:

```
Secure-Session-Registration: (ES256 RS256);challenge="…";path="/dbsc/main/register";provider_key="<thumbprint>";provider_session_id="<sp session id>";provider_url="https://idp.example"
```

`provider_key` is the SHA-256 JWK thumbprint (RFC 7638, base64url without padding) of the provider
session's key. The browser reuses that key only after fetching, without credentials, both
`/.well-known/device-bound-sessions` documents and checking that the SP lists the RP in
`relying_origins` and that the RP names the SP as `provider_origin`. It then registers with a
proof embedding the shared key, which the RP verifies hashes to the announced `provider_key`.

The bundle implements both halves:

- **Relying party.** Hand the provider coordinates, obtained out of band from the provider (e.g.
  claims of the federated login), to the badge:

  ```php
  use SpomkyLabs\DbscBundle\Protocol\SessionProvider;

  $passport->addBadge((new DeviceBoundSessionBadge())->enable()->setProvider(
      new SessionProvider('https://idp.example', $providerSessionId, $providerKeyThumbprint),
  ));
  ```

  The header carries the three `provider_*` parameters, the expected thumbprint is bound to the
  challenge, and the registration handler rejects a proof whose embedded key does not hash to it.
  Declare the provider in the global configuration so the RP document is served:
  `dbsc.federation.provider_origin: 'https://idp.example'`.

- **Session provider.** Declare the relying parties allowed to share keys
  (`dbsc.federation.relying_origins`) so the SP document is served, and give each relying party
  the session identifier and key thumbprint of the user's session on the provider:
  `SessionBinding::sessionIdentifier` and `SessionBinding::keyThumbprint()` on the binding stored
  in your `SessionBindingRepository`.

Refresh and termination of a federated session are unchanged: the RP session has its own
identifier, cookie and refresh endpoint; only the key is shared.

Because the key is shared, a relying party can obtain proofs signed with it. What keeps such a
proof from being accepted by the provider is its `aud` claim, so a session provider should set
[`origin`](configuration.md#origin) and [`require_audience`](configuration.md#require_audience).

## Browser-skipped sessions

When a supporting browser cannot run DBSC for a session (the refresh endpoint was unreachable,
returned a server error, or a quota was exceeded) it lets the request through without the bound
cookie and adds a `Secure-Session-Skipped` request header naming the reason and the session. The
spec does not require the server to react; the bundle logs the occurrence (notice level) so you can
spot a misbehaving or unreachable refresh endpoint. No application wiring is required.

## Access control

The two endpoints have opposite requirements: `refresh` must be publicly reachable (it
authenticates through the device proof, not the session), while `register` runs right after an
interactive login and must require authentication. The access control rules to declare are given
in [Additive mode](additive-mode.md#access-control-for-the-endpoints).

## Signature algorithms

Proofs are JWS signed with `ES256` or `RS256` by default. The accepted set is configurable and is
resolved from algorithms registered as services; see [Extending the bundle](extending.md#algorithms).

The device key must fit the algorithm of the proof: an `ES256`, `ES384` or `ES512` proof is only
accepted with a key on its own curve (`P-256`, `P-384`, `P-521`), and an RSA key must be at least
2048 bits long with an odd public exponent greater than 1.

### Unbound sessions: the `none` algorithm

The specification lets a server list `none` among the accepted algorithms. A browser that cannot
bind a key to hardware (no TPM or Secure Enclave, or a software-key fallback) may then register
with an **unsigned** proof (`alg: none`, empty signature, no `jwk` header) and refresh the same
way. Such a session gets the session-management side of DBSC (short cookie, refresh cadence,
`continue: false`, logout cleanup) but **no cookie-theft protection**: nothing prevents a stolen
cookie from being refreshed elsewhere.

It is therefore off by default and enabled per firewall only by listing it explicitly:

```yaml
device_bound_session:
    algorithms: ['ES256', 'RS256', 'none']
```

When enabled, the registration header advertises it (`(ES256 RS256 none)`), an unsigned proof that
still embeds a key is rejected, and the binding is recorded with the placeholder key
`{"kty": "none"}`. The bundle keeps unbound and bound sessions strictly apart: the key type is
checked against the proof algorithm before verification, so an unsigned proof never refreshes a
device-bound session, and a signed proof never refreshes an unbound one.

To tell them apart in the application, use `SessionBinding::isDeviceBound()` on the stored binding,
or, in replacement mode, `DeviceBoundSessionToken::isDeviceBound()` on the security token, e.g. in
a voter that requires a device-bound session for sensitive actions. The web profiler flags unbound
bindings.
