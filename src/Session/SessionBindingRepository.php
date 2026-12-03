<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Session;

/**
 * Persists session ↔ device-key bindings.
 *
 * Implementations decide on storage (database, cache…). For production multi-node
 * deployments the store MUST be shared across nodes. A Doctrine ORM implementation can be
 * wired through the `dbsc.binding_repository` configuration option.
 */
interface SessionBindingRepository
{
    public function save(SessionBinding $binding): void;

    public function findBySessionIdentifier(string $sessionIdentifier): ?SessionBinding;

    /**
     * Finds the binding whose current bound-cookie token digest equals the given value. The
     * argument is the digest returned by {@see BoundCookieToken::hash()}, which is also what
     * {@see SessionBinding::$cookieToken} holds; the raw cookie value is never passed here. Used
     * by the security authenticator to resolve the user from the device-bound cookie.
     */
    public function findByCookieToken(string $cookieToken): ?SessionBinding;

    /**
     * Replaces the cookie token digest of the binding with the given session identifier, and
     * returns whether a binding was updated. Called on every refresh.
     *
     * The operation MUST only update an existing binding and MUST NOT create one: a refresh that
     * races a logout or {@see deleteByUserIdentifier()} would otherwise bring a revoked binding
     * back. Implement it as a single conditional write of the underlying store
     * (`UPDATE … WHERE session_identifier = ?`, checking the affected rows), never as a
     * {@see save()} of a binding read earlier.
     *
     * @param string $cookieToken the digest returned by {@see BoundCookieToken::hash()}
     */
    public function rotateCookieToken(string $sessionIdentifier, string $cookieToken): bool;

    public function deleteBySessionIdentifier(string $sessionIdentifier): void;

    /**
     * Deletes every binding of a user, signing all their devices out of their device-bound
     * sessions. Call it when the account's credentials change or the account is compromised
     * (password change or reset, "sign out everywhere", account deactivation).
     */
    public function deleteByUserIdentifier(string $userIdentifier): void;
}
