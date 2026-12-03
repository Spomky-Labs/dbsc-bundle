<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Protocol;

use Psr\Clock\ClockInterface;
use SpomkyLabs\DbscBundle\Challenge\Challenge;
use SpomkyLabs\DbscBundle\Challenge\ChallengeManagerInterface;
use SpomkyLabs\DbscBundle\Exception\SessionExpiredException;
use SpomkyLabs\DbscBundle\Exception\UnknownSessionException;
use SpomkyLabs\DbscBundle\Jwt\DeviceProofVerifierInterface;
use SpomkyLabs\DbscBundle\Session\BoundCookieToken;
use SpomkyLabs\DbscBundle\Session\SessionBinding;
use SpomkyLabs\DbscBundle\Session\SessionBindingRepository;

/**
 * Handles the refresh step: verifies the signed proof against the stored device key, consumes
 * the challenge and mints a fresh bound cookie. The bound cookie lifetime governs how often this
 * runs; the optional session lifetime governs how long the credential itself stays valid (the
 * durable, remember-me-like part), independently of the short cookie. A binding past its session
 * lifetime is deleted, so its last cookie token cannot outlive it in the store.
 *
 * A challenge is only issued for a session that has a live binding, so the refresh endpoint cannot
 * be used to fill the challenge store. Only the digest of the cookie token is recorded.
 */
final readonly class RefreshHandler implements RefreshHandlerInterface
{
    public function __construct(
        private DeviceProofVerifierInterface $verifier,
        private ChallengeManagerInterface $challengeManager,
        private SessionBindingRepository $bindings,
        private SessionConfigFactoryInterface $configFactory,
        private TokenGeneratorInterface $tokens,
        private ClockInterface $clock,
        private ?int $sessionLifetime = null,
    ) {
    }

    public function challenge(string $sessionIdentifier): Challenge
    {
        $this->liveBinding($sessionIdentifier);

        return $this->challengeManager->issueForRefresh($sessionIdentifier);
    }

    public function refresh(
        string $sessionIdentifier,
        string $proofToken,
        string $origin,
        ?string $expectedAudience = null,
    ): IssuedSession {
        $binding = $this->liveBinding($sessionIdentifier);

        $proof = $this->verifier->verifyRefresh($proofToken, $binding->publicKeyJwk, $expectedAudience);
        $this->challengeManager->consumeForRefresh($proof->challenge(), $sessionIdentifier);

        $cookieToken = BoundCookieToken::create($this->tokens->generate(), $this->clock->now()->getTimestamp());
        $this->bindings->save($binding->withCookieToken(BoundCookieToken::hash($cookieToken)));

        return new IssuedSession(
            $sessionIdentifier,
            $cookieToken,
            $this->configFactory->create($sessionIdentifier, $origin),
        );
    }

    /**
     * Returns the binding of the session, deleting it and failing when its lifetime has elapsed.
     */
    private function liveBinding(string $sessionIdentifier): SessionBinding
    {
        $binding = $this->bindings->findBySessionIdentifier($sessionIdentifier);
        if ($binding === null) {
            throw UnknownSessionException::forIdentifier($sessionIdentifier);
        }

        if ($binding->isExpired($this->sessionLifetime, $this->clock->now()->getTimestamp())) {
            $this->bindings->deleteBySessionIdentifier($sessionIdentifier);

            throw SessionExpiredException::forIdentifier($sessionIdentifier);
        }

        return $binding;
    }
}
