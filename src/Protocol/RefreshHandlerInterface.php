<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Protocol;

use SpomkyLabs\DbscBundle\Challenge\Challenge;
use SpomkyLabs\DbscBundle\Exception\DbscException;
use SpomkyLabs\DbscBundle\Exception\SessionExpiredException;
use SpomkyLabs\DbscBundle\Exception\TooManyChallengesException;
use SpomkyLabs\DbscBundle\Exception\UnknownSessionException;

/**
 * Handles the refresh step of the DBSC protocol.
 */
interface RefreshHandlerInterface
{
    /**
     * Issues the challenge a device must sign to refresh the given session.
     *
     * @throws UnknownSessionException    when no binding exists for the session
     * @throws SessionExpiredException    when the session lifetime has elapsed
     * @throws TooManyChallengesException when the session asked for too many challenges
     */
    public function challenge(string $sessionIdentifier): Challenge;

    /**
     * Verifies the refresh proof and issues a new bound cookie.
     *
     * @throws UnknownSessionException when no binding exists for the session, or it was deleted
     *                                 while the refresh was in flight
     * @throws SessionExpiredException when the session lifetime has elapsed
     * @throws DbscException           when the proof or its challenge is rejected
     */
    public function refresh(
        string $sessionIdentifier,
        string $proofToken,
        string $origin,
        ?string $expectedAudience = null,
    ): IssuedSession;
}
