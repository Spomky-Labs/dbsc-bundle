<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Challenge;

/**
 * Issues and validates single-use challenges.
 */
interface ChallengeManagerInterface
{
    /**
     * Issues a challenge bound to a subject: the identifier of the session being refreshed, or
     * {@see Challenge::registrationSubject()} for the user registering a device.
     */
    public function issue(?string $sessionIdentifier = null, ?string $authorization = null): Challenge;

    /**
     * Validates and consumes a presented challenge so it cannot be replayed, returning the
     * consumed challenge so the caller can inspect what was bound to it (session, authorization).
     * Implementations MUST reject a challenge whose subject is not exactly the expected one,
     * including when either is null.
     */
    public function consume(string $value, ?string $expectedSessionIdentifier = null): Challenge;
}
