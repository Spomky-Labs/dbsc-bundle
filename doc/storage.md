# Production storage

The bundle persists two kinds of state: the session bindings (which device key belongs to which
session and user) and the issued challenges. Both ship with in-memory implementations that are
wiped on every process and are not shared between nodes. They are meant for development and tests
only.

A production deployment, and any deployment running more than one process, must replace them with
shared, persistent stores. The bundle enforces it: outside the `dev` and `test` environments the
container does not compile unless the firewall sets both `binding_repository` and
`challenge_store`.

## Session bindings

A binding holds the session identifier, the device public key, the user identifier and the digest
of the rotating cookie token. Implement
`SpomkyLabs\DbscBundle\Session\SessionBindingRepository`:

```php
interface SessionBindingRepository
{
    public function save(SessionBinding $binding): void;

    public function findBySessionIdentifier(string $sessionIdentifier): ?SessionBinding;

    public function findByCookieToken(string $cookieToken): ?SessionBinding;

    public function rotateCookieToken(string $sessionIdentifier, string $cookieToken): bool;

    public function deleteBySessionIdentifier(string $sessionIdentifier): void;

    public function deleteByUserIdentifier(string $userIdentifier): void;
}
```

`rotateCookieToken` is called on every refresh with the digest of the new cookie token. It **must
only update an existing binding** and return whether one was updated; it must never create one. A
refresh can race a logout or a `deleteByUserIdentifier`: if the rotation wrote the whole binding
back, the binding that was just revoked would come back. Use a single conditional write, such as
`UPDATE dbsc_binding SET cookie_token = ? WHERE session_identifier = ?`, and return whether a row
was affected. Do not implement it by loading the binding and calling `save`.

`findByCookieToken` is on the hot path in the device-bound credential mode (it runs on every
authenticated request), so index the cookie-token column.

The store never receives the cookie value itself. `SessionBinding::$cookieToken` and the argument of
`findByCookieToken` are both the **SHA-256 digest** of the cookie value, as 64 lowercase hexadecimal
characters (`BoundCookieToken::hash()`). Store it exactly as given, in a column of at least 64
characters, and look it up by equality. Reading the table therefore never yields a value that could
be replayed as a cookie.

`deleteByUserIdentifier` removes every binding of a user. The bundle does not call it on its own:
call it from your application whenever the account's credentials change or the account may be
compromised (password change or reset, "sign out everywhere", account deactivation). The user's
bound cookies are then refused at once and their refreshes are terminated; see
[Ending a device-bound session](replacement-mode.md#ending-a-device-bound-session).

Register your implementation as a service and reference it per firewall:

```yaml
# config/packages/security.yaml
security:
    firewalls:
        main:
            device_bound_session:
                binding_repository: App\Security\Dbsc\DoctrineSessionBindingRepository
```

A Doctrine implementation typically maps a small entity (session identifier as primary key, the
JWK as JSON, the user identifier, the cookie token digest, timestamps) and delegates the lookups and
deletions to the entity manager. Rotating the cookie token on refresh is a single DQL or SQL
`UPDATE`, not a `persist` of the entity.

A binding also records when it was created (`SessionBinding::$createdAt`), which
[`session_lifetime`](configuration.md#session_lifetime) is measured from, and its key may be the
placeholder `{"kty": "none"}` for an [unbound session](protocol.md#unbound-sessions-the-none-algorithm).
Persist both as given. Expired bindings are deleted when their device next refreshes; a device that
never comes back leaves its binding behind, so purge rows older than `session_lifetime`
periodically.

> **Upgrading from 0.3.** Both store contracts changed, and the cookie token is now stored as a
> digest. See [Upgrading from 0.3 to 0.4](upgrade-0.4.md).

## Challenges

Challenges are short-lived and single use. Implement
`SpomkyLabs\DbscBundle\Challenge\ChallengeStore`:

```php
interface ChallengeStore
{
    public function save(Challenge $challenge): void;

    public function consume(string $value): ?Challenge;
}
```

`consume` removes the challenge and returns it, or returns `null` when it is unknown, expired or
already consumed. It **must be atomic**: when the same challenge is presented twice at the same
time, only one call may receive it. Use a single operation of your store for that (`GETDEL` in
Redis, `DELETE … RETURNING` in SQL), never a read followed by a delete. A `Challenge` carries the
session identifier (refresh), or the user identifier with the optional authorization value and
provider key thumbprint (registration); persist all of them.

Size the store for one entry per pending refresh. With
[`preprovision_challenge`](configuration.md#preprovision_challenge) it also holds one entry per
active session, kept for `cookie.lifetime + challenge_ttl` seconds. A
[`challenge_limiter`](configuration.md#challenge_limiter) bounds what a single session can add.

A cache pool (`Psr\Cache` or a Symfony cache adapter) backed by a shared store such as Redis is a
natural fit, with the challenge TTL as the cache item lifetime. Register your store as a service
and reference it per firewall:

```yaml
# config/services.yaml
services:
    App\Security\Dbsc\CacheChallengeStore: ~
```

```yaml
# config/packages/security.yaml
security:
    firewalls:
        main:
            device_bound_session:
                challenge_store: App\Security\Dbsc\CacheChallengeStore
```

## Why sharing matters

In the device-bound credential mode the refresh flow issues a challenge on one request and
verifies the signed proof on the next. With unshared stores those two requests can land on
different nodes and the challenge will not be found, breaking the refresh. A stale or
node-local binding likewise fails to authenticate. Always use a store reachable from every node.
