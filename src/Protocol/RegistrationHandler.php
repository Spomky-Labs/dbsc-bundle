<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Protocol;

use function hash_equals;
use Psr\Clock\ClockInterface;
use SpomkyLabs\DbscBundle\Challenge\Challenge;
use SpomkyLabs\DbscBundle\Challenge\ChallengeManagerInterface;
use SpomkyLabs\DbscBundle\Exception\InvalidChallengeException;
use SpomkyLabs\DbscBundle\Exception\InvalidProofException;
use SpomkyLabs\DbscBundle\Jwt\DeviceProofVerifierInterface;
use SpomkyLabs\DbscBundle\Session\BoundCookieToken;
use SpomkyLabs\DbscBundle\Session\SessionBinding;
use SpomkyLabs\DbscBundle\Session\SessionBindingRepository;

/**
 * Handles the registration (StartSession) step: verifies the device key, consumes the
 * login challenge, records the binding and issues the first bound cookie. The challenge must be
 * the one issued at the login of the very user being bound, so an authenticated session alone
 * (for example a stolen session cookie) cannot register a device key. A registration without a
 * user is refused.
 */
final readonly class RegistrationHandler implements RegistrationHandlerInterface
{
    public function __construct(
        private DeviceProofVerifierInterface $verifier,
        private ChallengeManagerInterface $challengeManager,
        private SessionBindingRepository $bindings,
        private SessionConfigFactoryInterface $configFactory,
        private TokenGeneratorInterface $tokens,
        private ClockInterface $clock,
    ) {
    }

    /**
     * Verifies the registration proof, consumes the login challenge, records the binding and
     * issues the first bound cookie. When an `authorization` value was bound to the challenge, the
     * proof must echo it back unchanged (spec § 9.10) or it is rejected. When a `provider_key`
     * thumbprint was bound to it (federated registration), the embedded key must hash to that
     * thumbprint, i.e. be the provider's key, or it is rejected.
     */
    public function register(
        string $proofToken,
        ?string $userIdentifier,
        string $origin,
        ?string $expectedAudience = null,
    ): IssuedSession {
        $proof = $this->verifier->verifyRegistration($proofToken, $expectedAudience);
        if ($userIdentifier === null) {
            throw InvalidChallengeException::notIssuedForThisRegistration();
        }

        $challenge = $this->challengeManager->consume(
            $proof->challenge(),
            Challenge::registrationSubject($userIdentifier),
        );

        $expectedAuthorization = $challenge->authorization;
        if ($expectedAuthorization !== null
            && ! hash_equals($expectedAuthorization, $proof->authorization() ?? '')
        ) {
            throw InvalidProofException::authorizationMismatch();
        }

        $expectedProviderKey = $challenge->providerKey;
        if ($expectedProviderKey !== null && (! $proof->isDeviceBound() || ! hash_equals($expectedProviderKey, $proof->keyThumbprint()))) {
            throw InvalidProofException::providerKeyMismatch();
        }

        $now = $this->clock->now()
            ->getTimestamp();
        $sessionIdentifier = $this->tokens->generate();
        $cookieToken = BoundCookieToken::create($this->tokens->generate(), $now);
        $this->bindings->save(new SessionBinding(
            $sessionIdentifier,
            $proof->publicKeyJwk,
            $userIdentifier,
            $now,
            $cookieToken,
        ));

        return new IssuedSession(
            $sessionIdentifier,
            $cookieToken,
            $this->configFactory->create($sessionIdentifier, $origin),
        );
    }
}
