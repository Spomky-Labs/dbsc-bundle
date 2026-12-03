<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Challenge;

use function hash_equals;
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

    public function issueForRegistration(
        string $userIdentifier,
        ?string $authorization = null,
        ?string $providerKey = null,
    ): Challenge {
        return $this->issue(
            new Challenge(
                $this->generateValue(),
                $this->expiry(null),
                null,
                $authorization,
                $providerKey,
                $userIdentifier,
            ),
        );
    }

    public function issueForRefresh(string $sessionIdentifier, ?int $ttl = null): Challenge
    {
        return $this->issue(new Challenge($this->generateValue(), $this->expiry($ttl), $sessionIdentifier));
    }

    public function consumeForRegistration(string $value, string $userIdentifier): Challenge
    {
        $challenge = $this->take($value);
        if ($challenge->sessionIdentifier !== null
            || $challenge->userIdentifier === null
            || ! hash_equals($challenge->userIdentifier, $userIdentifier)
        ) {
            throw InvalidChallengeException::notIssuedForThisRegistration();
        }

        return $challenge;
    }

    public function consumeForRefresh(string $value, string $sessionIdentifier): Challenge
    {
        $challenge = $this->take($value);
        if ($challenge->userIdentifier !== null
            || $challenge->sessionIdentifier === null
            || ! hash_equals($challenge->sessionIdentifier, $sessionIdentifier)
        ) {
            throw InvalidChallengeException::sessionMismatch();
        }

        return $challenge;
    }

    private function issue(Challenge $challenge): Challenge
    {
        $this->store->save($challenge);

        return $challenge;
    }

    /**
     * Removes the presented challenge from the store before anything is checked about it, so a
     * challenge presented for the wrong purpose or subject is spent all the same.
     */
    private function take(string $value): Challenge
    {
        if ($value === '') {
            throw InvalidChallengeException::missing();
        }

        $challenge = $this->store->consume($value);
        if ($challenge === null || $challenge->isExpired($this->clock->now()->getTimestamp())) {
            throw InvalidChallengeException::unknownOrExpired();
        }

        return $challenge;
    }

    private function expiry(?int $ttl): int
    {
        return $this->clock->now()
            ->getTimestamp() + ($ttl ?? $this->ttl);
    }

    private function generateValue(): string
    {
        return rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
    }
}
