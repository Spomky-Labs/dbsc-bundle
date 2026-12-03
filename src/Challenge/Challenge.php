<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Challenge;

use function hash;

/**
 * A single-use challenge tied to a session identifier and an expiry timestamp.
 *
 * On registration the challenge also carries the optional `authorization` value emitted in the
 * `Secure-Session-Registration` header, so the proof can be checked to echo it back exactly as
 * the spec requires, and the optional `provider_key` thumbprint of a federated registration, so
 * the proof can be checked to embed that very key.
 *
 * Every challenge is bound to one subject, held in `sessionIdentifier`: a refresh challenge to the
 * device-bound session being refreshed, a registration challenge to the user who just logged in
 * (as the reserved value returned by {@see registrationSubject()}). A challenge is only accepted
 * for the subject it was issued for, so the two kinds are never interchangeable.
 */
final readonly class Challenge
{
    public function __construct(
        public string $value,
        public int $expiresAt,
        public ?string $sessionIdentifier = null,
        public ?string $authorization = null,
        public ?string $providerKey = null,
    ) {
    }

    /**
     * The subject a registration challenge is bound to for the given user. It is derived from the
     * user identifier and carries a prefix that no session identifier of an existing binding can
     * have, so a challenge issued for a refresh never matches it.
     */
    public static function registrationSubject(string $userIdentifier): string
    {
        return 'registration|' . hash('sha256', $userIdentifier);
    }

    public function isExpired(int $now): bool
    {
        return $now >= $this->expiresAt;
    }
}
