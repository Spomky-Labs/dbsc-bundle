<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Challenge;

/**
 * A single-use challenge tied to a session identifier and an expiry timestamp.
 *
 * On registration the challenge also carries the optional `authorization` value emitted in the
 * `Secure-Session-Registration` header, so the proof can be checked to echo it back exactly as
 * the spec requires, and the optional `provider_key` thumbprint of a federated registration, so
 * the proof can be checked to embed that very key.
 *
 * Every challenge is issued for exactly one purpose and one subject. A registration challenge
 * carries the identifier of the user who just logged in and no session identifier; a refresh
 * challenge carries the identifier of the device-bound session it was issued for. The two are
 * never interchangeable.
 */
final readonly class Challenge
{
    public function __construct(
        public string $value,
        public int $expiresAt,
        public ?string $sessionIdentifier = null,
        public ?string $authorization = null,
        public ?string $providerKey = null,
        public ?string $userIdentifier = null,
    ) {
    }

    public function isExpired(int $now): bool
    {
        return $now >= $this->expiresAt;
    }
}
