<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Protocol;

/**
 * Handles the registration (StartSession) step of the DBSC protocol.
 */
interface RegistrationHandlerInterface
{
    /**
     * Binds a device key to the given user and issues the first bound cookie. The proof must carry
     * the challenge issued at that user's login.
     */
    public function register(
        string $proofToken,
        string $userIdentifier,
        string $origin,
        ?string $expectedAudience = null,
    ): IssuedSession;
}
