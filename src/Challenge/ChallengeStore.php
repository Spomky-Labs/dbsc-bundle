<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Challenge;

/**
 * Stores issued challenges so a presented proof can be matched against a previously
 * emitted, non-expired, single-use challenge.
 */
interface ChallengeStore
{
    public function save(Challenge $challenge): void;

    /**
     * Removes the challenge with the given value and returns it, or returns null when it is
     * unknown, expired or already consumed.
     *
     * The operation MUST be atomic: when the same value is presented concurrently, exactly one
     * caller receives the challenge. Implement it with a single operation of the underlying store
     * (`GETDEL`, `DELETE … RETURNING`), never a read followed by a delete.
     */
    public function consume(string $value): ?Challenge;
}
