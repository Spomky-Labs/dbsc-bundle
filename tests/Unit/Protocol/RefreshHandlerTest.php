<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Tests\Unit\Protocol;

use Closure;
use DateTimeImmutable;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\DbscBundle\Challenge\Challenge;
use SpomkyLabs\DbscBundle\Challenge\ChallengeManagerInterface;
use SpomkyLabs\DbscBundle\Exception\SessionExpiredException;
use SpomkyLabs\DbscBundle\Exception\TooManyChallengesException;
use SpomkyLabs\DbscBundle\Exception\UnknownSessionException;
use SpomkyLabs\DbscBundle\Jwt\DeviceProof;
use SpomkyLabs\DbscBundle\Jwt\DeviceProofVerifierInterface;
use SpomkyLabs\DbscBundle\Protocol\RefreshHandler;
use SpomkyLabs\DbscBundle\Protocol\SessionConfigFactoryInterface;
use SpomkyLabs\DbscBundle\Protocol\TokenGeneratorInterface;
use SpomkyLabs\DbscBundle\Session\BoundCookieToken;
use SpomkyLabs\DbscBundle\Session\InMemorySessionBindingRepository;
use SpomkyLabs\DbscBundle\Session\SessionBinding;
use SpomkyLabs\DbscBundle\Tests\FixedClock;
use Symfony\Component\RateLimiter\RateLimiterFactory;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\RateLimiter\Storage\InMemoryStorage;

/**
 * @internal
 */
final class RefreshHandlerTest extends TestCase
{
    private const NOW = 1_800_000_000;

    #[Test]
    public function itRotatesTheCookieTokenStampedWithItsIssueTime(): void
    {
        // Given a binding whose current token was issued ten minutes ago
        $repository = $this->repositoryWith(BoundCookieToken::create('old', self::NOW - 600), self::NOW - 600);
        $handler = $this->createHandler($repository);

        // When
        $issued = $handler->refresh('sid', 'proof', 'https://example.com');

        // Then the new token carries the refresh time and its digest replaces the old one in the binding
        static::assertSame(BoundCookieToken::create('random', self::NOW), $issued->cookieValue);
        static::assertSame(
            BoundCookieToken::hash($issued->cookieValue),
            $repository->findBySessionIdentifier('sid')?->cookieToken,
        );
    }

    #[Test]
    public function itDeletesABindingPastItsSessionLifetime(): void
    {
        // Given a binding created an hour ago, with a one-hour session lifetime
        $repository = $this->repositoryWith(BoundCookieToken::create('old', self::NOW - 60), self::NOW - 3600);
        $handler = $this->createHandler($repository, 3600);

        // When
        try {
            $handler->refresh('sid', 'proof', 'https://example.com');
            static::fail('The expired session was refreshed.');
        } catch (SessionExpiredException) {
        }

        // Then the binding and its last cookie token are gone
        static::assertNull($repository->findBySessionIdentifier('sid'));
        static::assertNull(
            $repository->findByCookieToken(BoundCookieToken::hash(BoundCookieToken::create('old', self::NOW - 60))),
        );
    }

    #[Test]
    public function itIssuesAChallengeForALiveSession(): void
    {
        // Given a live binding
        $repository = $this->repositoryWith(BoundCookieToken::create('old', self::NOW - 60), self::NOW - 60);

        // When
        $challenge = $this->createHandler($repository)
            ->challenge('sid');

        // Then
        static::assertSame('next-challenge', $challenge->value);
    }

    #[Test]
    public function itIssuesNoChallengeForAnUnknownSession(): void
    {
        // Given no binding at all
        $handler = $this->createHandler(new InMemorySessionBindingRepository());

        // Then
        $this->expectException(UnknownSessionException::class);

        // When
        $handler->challenge('sid');
    }

    #[Test]
    public function itIssuesNoChallengeForASessionPastItsLifetime(): void
    {
        // Given a binding created an hour ago, with a one-hour session lifetime
        $repository = $this->repositoryWith(BoundCookieToken::create('old', self::NOW - 60), self::NOW - 3600);
        $handler = $this->createHandler($repository, 3600);

        // When
        try {
            $handler->challenge('sid');
            static::fail('A challenge was issued for an expired session.');
        } catch (SessionExpiredException) {
        }

        // Then the binding is gone
        static::assertNull($repository->findBySessionIdentifier('sid'));
    }

    #[Test]
    public function itDoesNotRestoreABindingDeletedWhileTheRefreshWasInFlight(): void
    {
        // Given a live binding that is revoked while its refresh proof is being verified
        $repository = $this->repositoryWith(BoundCookieToken::create('old', self::NOW - 60), self::NOW - 60);
        $handler = $this->createHandler(
            $repository,
            onVerify: static fn () => $repository->deleteByUserIdentifier('alice'),
        );

        // When
        try {
            $handler->refresh('sid', 'proof', 'https://example.com');
            static::fail('The revoked session was refreshed.');
        } catch (UnknownSessionException) {
        }

        // Then the binding stays deleted
        static::assertNull($repository->findBySessionIdentifier('sid'));
    }

    #[Test]
    public function itRefusesChallengesBeyondTheLimiterOfTheSession(): void
    {
        // Given a live binding and a limiter allowing two challenges per session
        $repository = $this->repositoryWith(BoundCookieToken::create('old', self::NOW - 60), self::NOW - 60);
        $limiter = new RateLimiterFactory([
            'id' => 'dbsc_challenge',
            'policy' => 'fixed_window',
            'limit' => 2,
            'interval' => '1 minute',
        ], new InMemoryStorage());
        $handler = $this->createHandler($repository, challengeLimiter: $limiter);
        $handler->challenge('sid');
        $handler->challenge('sid');

        // Then
        $this->expectException(TooManyChallengesException::class);

        // When a third one is requested
        $handler->challenge('sid');
    }

    private function createHandler(
        InMemorySessionBindingRepository $repository,
        ?int $sessionLifetime = null,
        ?Closure $onVerify = null,
        ?RateLimiterFactoryInterface $challengeLimiter = null,
    ): RefreshHandler {
        $verifier = static::createStub(DeviceProofVerifierInterface::class);
        $verifier->method('verifyRefresh')
            ->willReturnCallback(static function () use ($onVerify): DeviceProof {
                if ($onVerify !== null) {
                    $onVerify();
                }

                return new DeviceProof([
                    'kty' => 'EC',
                ], [
                    'jti' => 'challenge',
                ]);
            });
        $challengeManager = static::createStub(ChallengeManagerInterface::class);
        $challengeManager->method('consumeForRefresh')
            ->willReturn(new Challenge('challenge', self::NOW + 300, 'sid'));
        $challengeManager->method('issueForRefresh')
            ->willReturn(new Challenge('next-challenge', self::NOW + 300, 'sid'));
        $tokens = static::createStub(TokenGeneratorInterface::class);
        $tokens->method('generate')
            ->willReturn('random');

        return new RefreshHandler(
            $verifier,
            $challengeManager,
            $repository,
            static::createStub(SessionConfigFactoryInterface::class),
            $tokens,
            new FixedClock(new DateTimeImmutable('@' . self::NOW)),
            $sessionLifetime,
            $challengeLimiter,
        );
    }

    private function repositoryWith(string $cookieToken, int $createdAt): InMemorySessionBindingRepository
    {
        $repository = new InMemorySessionBindingRepository();
        $repository->save(new SessionBinding('sid', [
            'kty' => 'EC',
        ], 'alice', $createdAt, BoundCookieToken::hash($cookieToken)));

        return $repository;
    }
}
