<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Tests\Unit\Challenge;

use DateTimeImmutable;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\DbscBundle\Challenge\Challenge;
use SpomkyLabs\DbscBundle\Challenge\ChallengeManager;
use SpomkyLabs\DbscBundle\Challenge\InMemoryChallengeStore;
use SpomkyLabs\DbscBundle\Exception\InvalidChallengeException;
use SpomkyLabs\DbscBundle\Tests\FixedClock;

/**
 * @internal
 */
final class ChallengeManagerTest extends TestCase
{
    #[Test]
    public function itIssuesAndConsumesAChallengeOnce(): void
    {
        // Given
        $manager = $this->createManager();
        $challenge = $manager->issue('session-A');

        // When
        $manager->consume($challenge->value, 'session-A');

        // Then a second consumption fails (single use)
        $this->expectException(InvalidChallengeException::class);
        $manager->consume($challenge->value, 'session-A');
    }

    #[Test]
    public function itRejectsAnEmptyChallenge(): void
    {
        // Given
        $manager = $this->createManager();

        // Then
        $this->expectException(InvalidChallengeException::class);

        // When
        $manager->consume('', 'session-A');
    }

    #[Test]
    public function itRejectsAnUnknownChallenge(): void
    {
        // Given
        $manager = $this->createManager();

        // Then
        $this->expectException(InvalidChallengeException::class);

        // When
        $manager->consume('never-issued', 'session-A');
    }

    #[Test]
    public function itRejectsAnExpiredChallenge(): void
    {
        // Given
        $clock = new FixedClock(new DateTimeImmutable('2026-01-01T00:00:00+00:00'));
        $manager = new ChallengeManager(new InMemoryChallengeStore($clock), $clock, 300);
        $challenge = $manager->issue('session-A');

        // When the clock moves past the TTL
        $clock->set(new DateTimeImmutable('2026-01-01T00:10:00+00:00'));

        // Then
        $this->expectException(InvalidChallengeException::class);
        $manager->consume($challenge->value, 'session-A');
    }

    #[Test]
    public function itRejectsAChallengeBoundToAnotherSession(): void
    {
        // Given
        $manager = $this->createManager();
        $challenge = $manager->issue('session-A');

        // Then
        $this->expectException(InvalidChallengeException::class);

        // When consumed for a different session
        $manager->consume($challenge->value, 'session-B');
    }

    #[Test]
    public function itAcceptsAChallengeForItsBoundSession(): void
    {
        // Given
        $manager = $this->createManager();
        $challenge = $manager->issue('session-A');

        // When / Then (no exception)
        $manager->consume($challenge->value, 'session-A');
        static::assertNotSame('', $challenge->value);
    }

    #[Test]
    public function itPreservesTheProviderKeyWithATtlOverride(): void
    {
        $clock = new FixedClock(new DateTimeImmutable('2026-01-01T00:00:00+00:00'));
        $manager = new ChallengeManager(new InMemoryChallengeStore($clock), $clock, 300);
        $challenge = $manager->issue('session-A', null, 'provider-key', 900);

        static::assertSame('provider-key', $challenge->providerKey);
        static::assertSame($clock->now()->getTimestamp() + 900, $challenge->expiresAt);
        static::assertSame('provider-key', $manager->consume($challenge->value, 'session-A')->providerKey);
        static::assertSame($clock->now()->getTimestamp() + 300, $manager->issue()->expiresAt);
    }

    #[Test]
    public function itRejectsAChallengeIssuedWithoutASubject(): void
    {
        // Given a challenge bound to nothing
        $manager = $this->createManager();
        $challenge = $manager->issue();

        // Then
        $this->expectException(InvalidChallengeException::class);

        // When consumed for a session
        $manager->consume($challenge->value, 'session-A');
    }

    #[Test]
    public function itRejectsAConsumptionWithoutAnExpectedSubject(): void
    {
        // Given a challenge bound to a session
        $manager = $this->createManager();
        $challenge = $manager->issue('session-A');

        // Then
        $this->expectException(InvalidChallengeException::class);

        // When consumed without saying what it is expected to be bound to
        $manager->consume($challenge->value);
    }

    #[Test]
    public function itKeepsRegistrationAndRefreshChallengesApart(): void
    {
        // Given a challenge issued for the registration of "alice"
        $manager = $this->createManager();
        $challenge = $manager->issue(Challenge::registrationSubject('alice'));

        // Then
        $this->expectException(InvalidChallengeException::class);

        // When consumed for the refresh of a session named after the user
        $manager->consume($challenge->value, 'alice');
    }

    #[Test]
    public function itBindsARegistrationChallengeToItsUser(): void
    {
        // Given a challenge issued for the registration of "mallory"
        $manager = $this->createManager();
        $challenge = $manager->issue(Challenge::registrationSubject('mallory'));

        // Then
        $this->expectException(InvalidChallengeException::class);

        // When consumed for the registration of "alice"
        $manager->consume($challenge->value, Challenge::registrationSubject('alice'));
    }

    private function createManager(): ChallengeManager
    {
        $clock = new FixedClock(new DateTimeImmutable('2026-01-01T00:00:00+00:00'));

        return new ChallengeManager(new InMemoryChallengeStore($clock), $clock, 300);
    }
}
