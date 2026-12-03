<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Challenge;

use Psr\Clock\ClockInterface;
use SpomkyLabs\DbscBundle\Exception\InvalidChallengeException;

/**
 * Issues and validates single-use challenges.
 */
final readonly class ChallengeManager implements ChallengeManagerInterface
{
    public function __construct(
        private ChallengeStore $store,
        private ClockInterface $clock,
        private int $ttl,
    ) {
    }

    public function issue(
        ?string $sessionIdentifier = null,
        ?string $authorization = null,
        ?string $providerKey = null,
        ?int $ttl = null,
    ): Challenge {
        $value = self::base64UrlEncode(random_bytes(32));
        $challenge = new Challenge(
            $value,
            $this->clock->now()
                ->getTimestamp() + ($ttl ?? $this->ttl),
            $sessionIdentifier,
            $authorization,
            $providerKey,
        );
        $this->store->save($challenge);

        return $challenge;
    }

    /**
     * Validates that the presented challenge value was issued, not expired and bound to the
     * expected subject. Consumes it on success so it cannot be replayed and returns it so the
     * caller can inspect what was bound to it.
     *
     * The match is strict: a challenge issued without a subject, or consumed without an expected
     * one, is rejected. Otherwise a challenge obtained in one context (the refresh of any session,
     * the login of any user) could be spent in another.
     */
    public function consume(string $value, ?string $expectedSessionIdentifier = null): Challenge
    {
        if ($value === '') {
            throw InvalidChallengeException::missing();
        }

        $challenge = $this->store->get($value);
        if ($challenge === null) {
            throw InvalidChallengeException::unknownOrExpired();
        }

        if ($expectedSessionIdentifier === null
            || $challenge->sessionIdentifier === null
            || ! hash_equals($challenge->sessionIdentifier, $expectedSessionIdentifier)
        ) {
            throw InvalidChallengeException::sessionMismatch();
        }

        $this->store->consume($value);

        return $challenge;
    }

    private static function base64UrlEncode(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }
}
