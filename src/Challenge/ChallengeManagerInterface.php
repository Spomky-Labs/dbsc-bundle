<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Challenge;

use SpomkyLabs\DbscBundle\Exception\InvalidChallengeException;

/**
 * Issues and validates single-use challenges.
 *
 * A challenge is issued for one purpose and can only be spent for that purpose: a registration
 * challenge belongs to the user who just logged in, a refresh challenge to one device-bound
 * session. A presented challenge is always removed from the store, whether it is accepted or not,
 * so it can never be presented twice.
 */
interface ChallengeManagerInterface
{
    /**
     * Issues the challenge emitted at login, for the registration of a device key by the given
     * user. Records what the registration proof will be checked against: the `authorization` value
     * it must echo and the `provider_key` thumbprint its embedded key must hash to.
     */
    public function issueForRegistration(
        string $userIdentifier,
        ?string $authorization = null,
        ?string $providerKey = null,
    ): Challenge;

    /**
     * Issues a challenge for the refresh of the given device-bound session. `$ttl` overrides the
     * configured lifetime, in seconds, for a challenge that must outlive it.
     */
    public function issueForRefresh(string $sessionIdentifier, ?int $ttl = null): Challenge;

    /**
     * Consumes a challenge presented by a registration proof and returns it so the caller can
     * check what was bound to it.
     *
     * @throws InvalidChallengeException when the challenge is missing, unknown, expired, already
     *                                   consumed, or was not issued for the registration of this user
     */
    public function consumeForRegistration(string $value, string $userIdentifier): Challenge;

    /**
     * Consumes a challenge presented by a refresh proof.
     *
     * @throws InvalidChallengeException when the challenge is missing, unknown, expired, already
     *                                   consumed, or was not issued for the refresh of this session
     */
    public function consumeForRefresh(string $value, string $sessionIdentifier): Challenge;
}
