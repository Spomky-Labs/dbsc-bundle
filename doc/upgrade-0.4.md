# Upgrading from 0.3 to 0.4

0.4 adds federated sessions, pre-provisioned challenges and unbound (`none`) sessions, and hardens
the protocol implementation. An application that only uses the firewall configuration upgrades
without code changes, provided it already declares persistent stores. An application that ships
its own `SessionBindingRepository` or `ChallengeStore` has to adapt them: both contracts changed.

## Checklist

1. Set `binding_repository` and `challenge_store` on every firewall used outside `dev` and `test`.
2. Add `rotateCookieToken` and `deleteByUserIdentifier` to your binding repository.
3. Rewrite your challenge store around the single atomic `consume`, and persist the new
   `Challenge` fields.
4. Convert the stored cookie tokens to digests, or accept one extra refresh per session.
5. Set `origin` (or `framework.trusted_hosts`) and review the new options.

## Configuration

**Persistent stores are now mandatory in production.** Outside the `dev` and `test` environments the
container no longer compiles when a firewall keeps the default in-memory `binding_repository` or
`challenge_store`. See [Production storage](storage.md).

New per-firewall options, all optional:

| Option | Default | Purpose |
| --- | --- | --- |
| [`origin`](configuration.md#origin) | `null` | Fixed origin used to check the `aud` claim instead of the request host |
| [`require_audience`](configuration.md#require_audience) | `false` | Refuse a proof without an `aud` claim |
| [`challenge_limiter`](configuration.md#challenge_limiter) | `null` | Rate limiter capping the refresh challenges of one session |
| [`preprovision_challenge`](configuration.md#preprovision_challenge) | `false` | Attach the next challenge to successful responses |
| `algorithms: [..., 'none']` | not listed | Accept [unbound sessions](protocol.md#unbound-sessions-the-none-algorithm) |

A new global section, [`dbsc.federation`](configuration.md#federation-global), serves the
`/.well-known/device-bound-sessions` document for federated sessions.

`challenge_ttl` and `cookie.lifetime` must now be at least `1`, and `session_lifetime` must be `null`
or at least `1`.

## Binding repository

`SessionBindingRepository` gained two methods:

```php
public function rotateCookieToken(string $sessionIdentifier, string $cookieToken): bool;

public function deleteByUserIdentifier(string $userIdentifier): void;
```

- `rotateCookieToken` replaces the `save()` the refresh used to do. It must only update an existing
  binding and report whether it did; see [Production storage](storage.md#session-bindings) for the
  reason and an example.
- `deleteByUserIdentifier` deletes every binding of a user. The bundle never calls it: call it when
  a password changes or an account is compromised.

**The store now holds a digest of the cookie token, not the token.** `SessionBinding::$cookieToken`
and the argument of `findByCookieToken` are the SHA-256 digest of the cookie value, as 64 lowercase
hexadecimal characters. Your lookup stays an equality on the same column; make sure the column
holds 64 characters.

Bindings written by 0.3 hold the raw value and need no migration to keep working: their cookie is
no longer recognised, the browser refreshes at its next expiry (a refresh only relies on the
session identifier and the device key), and the binding then records a digest. To avoid that gap,
convert the stored values when deploying, for example on MySQL:

```sql
UPDATE dbsc_binding SET cookie_token = SHA2(cookie_token, 256);
```

## Challenge store

`ChallengeStore::get()` is gone, and `consume()` now returns the challenge it removed:

```php
// 0.3
public function get(string $value): ?Challenge;
public function consume(string $value): void;

// 0.4
public function consume(string $value): ?Challenge;
```

`consume` must be atomic: when the same value is presented twice at the same time, only one caller
may receive the challenge. Use one operation of your store (`GETDEL` in Redis,
`DELETE … RETURNING` in SQL), never a read followed by a delete.

`Challenge` has two new properties, `userIdentifier` and `providerKey`, next to
`sessionIdentifier` and `authorization`. Persist all of them. `Challenge::registrationSubject()`
was removed: a registration challenge now carries the user identifier itself.

## Services you may have replaced or decorated

- `ChallengeManagerInterface`: `issue()` and `consume()` are replaced by `issueForRegistration()`,
  `issueForRefresh()`, `consumeForRegistration()` and `consumeForRefresh()`. A challenge is issued
  for one purpose and can only be spent for it.
- `RefreshHandlerInterface` gained `challenge()`, which issues the refresh challenge of a live
  session. `RefreshController` no longer receives the challenge manager and the repository.
- `RegistrationHandlerInterface::register()` takes a non-nullable user identifier.
- `RegistrationController` and `RefreshController` take a `ChallengePreprovisionerInterface` and an
  optional origin as their last constructor arguments.
- The response headers are built by `SecureSessionHeaders::challengeValue()` and
  `SecureSessionHeaders::quotedString()`, which escape their values as structured-field strings.

## Behaviour changes

- **The proof is read from the `Secure-Session-Response` header only.** A proof sent in the request
  body is ignored, as the specification defines no body.
- **Device keys are checked against the proof algorithm.** The key type must fit the algorithm, an
  `ES256`, `ES384` or `ES512` proof only verifies with a key on its own curve, and an RSA key needs
  an odd public exponent greater than 1.
- **A binding revoked during a refresh stays revoked.** A binding deleted while its refresh was in
  flight (logout, revocation) is answered as an unknown session (`401`) instead of being written
  back.
- **`429` on the refresh endpoint** when a `challenge_limiter` is configured and exhausted.
- **Values shown in the web profiler panel are escaped.** If you copied the panel template, apply
  the same change to your copy.
