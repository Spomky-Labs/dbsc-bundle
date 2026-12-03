<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Tests\Unit\Protocol;

use DateTimeImmutable;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\JWK;
use Jose\Component\KeyManagement\JWKFactory;
use Jose\Component\Signature\Algorithm\ES256;
use Jose\Component\Signature\Algorithm\None;
use Jose\Component\Signature\JWSBuilder;
use Jose\Component\Signature\Serializer\CompactSerializer;
use const JSON_THROW_ON_ERROR;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\DbscBundle\Challenge\Challenge;
use SpomkyLabs\DbscBundle\Challenge\ChallengeManager;
use SpomkyLabs\DbscBundle\Challenge\InMemoryChallengeStore;
use SpomkyLabs\DbscBundle\Exception\InvalidChallengeException;
use SpomkyLabs\DbscBundle\Exception\InvalidProofException;
use SpomkyLabs\DbscBundle\Jwt\AlgorithmProvider;
use SpomkyLabs\DbscBundle\Jwt\DeviceProof;
use SpomkyLabs\DbscBundle\Jwt\DeviceProofVerifier;
use SpomkyLabs\DbscBundle\Jwt\JwkThumbprint;
use SpomkyLabs\DbscBundle\Protocol\RegistrationHandler;
use SpomkyLabs\DbscBundle\Protocol\SessionConfigFactory;
use SpomkyLabs\DbscBundle\Protocol\TokenGenerator;
use SpomkyLabs\DbscBundle\Session\BoundCookieToken;
use SpomkyLabs\DbscBundle\Session\InMemorySessionBindingRepository;
use SpomkyLabs\DbscBundle\Tests\FixedClock;

/**
 * @internal
 */
final class RegistrationHandlerTest extends TestCase
{
    private FixedClock $clock;

    private ChallengeManager $challengeManager;

    private InMemorySessionBindingRepository $bindings;

    protected function setUp(): void
    {
        $this->clock = new FixedClock(new DateTimeImmutable('2026-01-01T00:00:00+00:00'));
        $this->challengeManager = new ChallengeManager(new InMemoryChallengeStore($this->clock), $this->clock, 300);
        $this->bindings = new InMemorySessionBindingRepository();
    }

    #[Test]
    public function itRegistersWhenTheProofEchoesTheExpectedAuthorization(): void
    {
        // Given a challenge issued with an authorization value, and a proof echoing it back
        $challenge = $this->challengeManager->issue(Challenge::registrationSubject('alice'), 'auth-token-123');
        $key = JWKFactory::createECKey('P-256');
        $proof = $this->sign($key, [
            'jti' => $challenge->value,
            'authorization' => 'auth-token-123',
        ]);

        // When
        $issued = $this->handler()
            ->register($proof, 'alice', 'https://example.com');

        // Then a binding is recorded for the issued session
        static::assertNotNull($this->bindings->findBySessionIdentifier($issued->sessionIdentifier));
    }

    #[Test]
    public function itRejectsAProofThatDoesNotEchoTheAuthorization(): void
    {
        // Given a challenge bound to an authorization value
        $challenge = $this->challengeManager->issue(Challenge::registrationSubject('alice'), 'auth-token-123');
        $key = JWKFactory::createECKey('P-256');
        $proof = $this->sign($key, [
            'jti' => $challenge->value,
            'authorization' => 'tampered',
        ]);

        // Then
        $this->expectException(InvalidProofException::class);

        // When the echoed authorization does not match
        $this->handler()
            ->register($proof, 'alice', 'https://example.com');
    }

    #[Test]
    public function itRegistersWhenNoAuthorizationWasRequested(): void
    {
        // Given a plain challenge (no authorization) and a proof without one
        $challenge = $this->challengeManager->issue(Challenge::registrationSubject('alice'));
        $key = JWKFactory::createECKey('P-256');
        $proof = $this->sign($key, [
            'jti' => $challenge->value,
        ]);

        // When
        $issued = $this->handler()
            ->register($proof, 'alice', 'https://example.com');

        // Then
        static::assertNotNull($this->bindings->findBySessionIdentifier($issued->sessionIdentifier));
    }

    #[Test]
    public function itRejectsAChallengeIssuedAtTheLoginOfAnotherUser(): void
    {
        // Given a challenge issued when "mallory" logged in, and a valid proof signing it
        $challenge = $this->challengeManager->issue(Challenge::registrationSubject('mallory'));
        $proof = $this->sign(JWKFactory::createECKey('P-256'), [
            'jti' => $challenge->value,
        ]);

        // Then
        $this->expectException(InvalidChallengeException::class);

        // When it is presented from a session authenticated as "alice"
        $this->handler()
            ->register($proof, 'alice', 'https://example.com');
    }

    #[Test]
    public function itRejectsARefreshChallenge(): void
    {
        // Given a challenge issued by the refresh endpoint, and a valid proof signing it
        $challenge = $this->challengeManager->issue('some-session');
        $proof = $this->sign(JWKFactory::createECKey('P-256'), [
            'jti' => $challenge->value,
        ]);

        // Then
        $this->expectException(InvalidChallengeException::class);

        // When it is presented to the registration step
        $this->handler()
            ->register($proof, 'alice', 'https://example.com');
    }

    #[Test]
    public function itRejectsAChallengeIssuedWithoutASubject(): void
    {
        // Given a challenge bound to nothing, and a valid proof signing it
        $challenge = $this->challengeManager->issue();
        $proof = $this->sign(JWKFactory::createECKey('P-256'), [
            'jti' => $challenge->value,
        ]);

        // Then
        $this->expectException(InvalidChallengeException::class);

        // When
        $this->handler()
            ->register($proof, 'alice', 'https://example.com');
    }

    #[Test]
    public function itRefusesToRegisterWithoutAUser(): void
    {
        // Given a valid challenge and proof, but no authenticated user
        $challenge = $this->challengeManager->issue(Challenge::registrationSubject('alice'));
        $proof = $this->sign(JWKFactory::createECKey('P-256'), [
            'jti' => $challenge->value,
        ]);

        // Then
        $this->expectException(InvalidChallengeException::class);

        // When
        $this->handler()
            ->register($proof, null, 'https://example.com');
    }

    #[Test]
    public function itIssuesAFirstCookieTokenStampedWithItsIssueTime(): void
    {
        // Given
        $challenge = $this->challengeManager->issue(Challenge::registrationSubject('alice'));
        $proof = $this->sign(JWKFactory::createECKey('P-256'), [
            'jti' => $challenge->value,
        ]);

        // When
        $issued = $this->handler()
            ->register($proof, 'alice', 'https://example.com');

        // Then the token carries the registration time and is the one recorded in the binding
        $now = $this->clock->now()
            ->getTimestamp();
        static::assertSame($now, BoundCookieToken::issuedAt($issued->cookieValue));
        static::assertSame($now, $this->bindings->findByCookieToken($issued->cookieValue)?->createdAt);
    }

    #[Test]
    public function itRegistersAFederatedSessionWhenTheProofEmbedsTheProviderKey(): void
    {
        // Given a challenge bound to the provider key thumbprint, and a proof made with that very key
        $providerKey = JWKFactory::createECKey('P-256');
        $challenge = $this->challengeManager->issue(
            Challenge::registrationSubject('alice'),
            null,
            JwkThumbprint::sha256($providerKey->toPublic()->all()),
        );
        $proof = $this->sign($providerKey, [
            'jti' => $challenge->value,
        ]);

        // When
        $issued = $this->handler()
            ->register($proof, 'alice', 'https://rp.example');

        // Then the binding records the shared key
        $binding = $this->bindings->findBySessionIdentifier($issued->sessionIdentifier);
        static::assertSame(JwkThumbprint::sha256($providerKey->toPublic()->all()), $binding?->keyThumbprint());
    }

    #[Test]
    public function itRejectsAFederatedRegistrationMadeWithAnotherKey(): void
    {
        // Given a challenge expecting the provider key, and a proof made with a fresh key instead
        $providerKey = JWKFactory::createECKey('P-256');
        $challenge = $this->challengeManager->issue(
            Challenge::registrationSubject('alice'),
            null,
            JwkThumbprint::sha256($providerKey->toPublic()->all()),
        );
        $proof = $this->sign(JWKFactory::createECKey('P-256'), [
            'jti' => $challenge->value,
        ]);

        // Then
        $this->expectException(InvalidProofException::class);
        $this->expectExceptionMessage('provider_key');

        // When
        $this->handler()
            ->register($proof, 'alice', 'https://rp.example');
    }

    #[Test]
    public function itRejectsAnUnsignedFederatedRegistration(): void
    {
        $providerKey = JWKFactory::createECKey('P-256');
        $challenge = $this->challengeManager->issue(
            Challenge::registrationSubject('alice'),
            null,
            JwkThumbprint::sha256($providerKey->toPublic()->all()),
        );
        $jws = (new JWSBuilder(new AlgorithmManager([new None()])))->create()
            ->withPayload(json_encode(['jti' => $challenge->value], JSON_THROW_ON_ERROR))
            ->addSignature(new JWK(DeviceProof::UNBOUND_KEY), [
                'alg' => 'none',
                'typ' => 'dbsc+jwt',
            ])
            ->build();
        $proof = (new CompactSerializer())->serialize($jws, 0);

        $this->expectException(InvalidProofException::class);
        $this->expectExceptionMessage('provider_key');

        $this->handler(['ES256', 'none'])->register($proof, 'alice', 'https://rp.example');
    }

    /**
     * @param list<string> $algorithms
     */
    private function handler(array $algorithms = ['ES256']): RegistrationHandler
    {
        $verifier = new DeviceProofVerifier(new AlgorithmProvider([new ES256(), new None()], $algorithms));
        $configFactory = new SessionConfigFactory('/dbsc/refresh', [
            'name' => 'dbsc_session',
            'path' => '/',
            'domain' => null,
            'secure' => true,
            'http_only' => true,
            'same_site' => 'lax',
            'lifetime' => 600,
        ]);

        return new RegistrationHandler(
            $verifier,
            $this->challengeManager,
            $this->bindings,
            $configFactory,
            new TokenGenerator(),
            $this->clock,
        );
    }

    /**
     * Signs a registration proof, embedding the key's public part in the `jwk` protected header.
     *
     * @param array<string, mixed> $payload
     */
    private function sign(JWK $key, array $payload): string
    {
        $jwk = $key->toPublic()
            ->all();

        $builder = new JWSBuilder(new AlgorithmManager([new ES256()]));
        $jws = $builder->create()
            ->withPayload(json_encode($payload, JSON_THROW_ON_ERROR))
            ->addSignature($key, [
                'alg' => 'ES256',
                'typ' => 'dbsc+jwt',
                'jwk' => $jwk,
            ])
            ->build();

        return (new CompactSerializer())->serialize($jws, 0);
    }
}
