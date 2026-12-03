<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Tests\Unit\Challenge;

use DateTimeImmutable;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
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
    public function itIssuesAndConsumesARefreshChallengeOnce(): void
    {
        // Given
        $manager = $this->createManager();
        $challenge = $manager->issueForRefresh('session-A');

        // When
        $consumed = $manager->consumeForRefresh($challenge->value, 'session-A');
        static::assertSame('session-A', $consumed->sessionIdentifier);

        // Then a second consumption fails (single use)
        $this->expectException(InvalidChallengeException::class);
        $manager->consumeForRefresh($challenge->value, 'session-A');
    }

    #[Test]
    public function itIssuesAndConsumesARegistrationChallengeOnce(): void
    {
        // Given
        $manager = $this->createManager();
        $challenge = $manager->issueForRegistration('alice', 'auth-code', 'provider-key');

        // When
        $consumed = $manager->consumeForRegistration($challenge->value, 'alice');
        static::assertSame('alice', $consumed->userIdentifier);
        static::assertNull($consumed->sessionIdentifier);
        static::assertSame('auth-code', $consumed->authorization);
        static::assertSame('provider-key', $consumed->providerKey);

        // Then a second consumption fails (single use)
        $this->expectException(InvalidChallengeException::class);
        $manager->consumeForRegistration($challenge->value, 'alice');
    }

    #[Test]
    public function itRejectsAnEmptyChallenge(): void
    {
        // Given
        $manager = $this->createManager();

        // Then
        $this->expectException(InvalidChallengeException::class);

        // When
        $manager->consumeForRefresh('', 'session-A');
    }

    #[Test]
    public function itRejectsAnUnknownChallenge(): void
    {
        // Given
        $manager = $this->createManager();

        // Then
        $this->expectException(InvalidChallengeException::class);

        // When
        $manager->consumeForRefresh('never-issued', 'session-A');
    }

    #[Test]
    public function itRejectsAnExpiredChallenge(): void
    {
        // Given
        $clock = new FixedClock(new DateTimeImmutable('2026-01-01T00:00:00+00:00'));
        $manager = new ChallengeManager(new InMemoryChallengeStore($clock), $clock, 300);
        $challenge = $manager->issueForRefresh('session-A');

        // When the clock moves past the TTL
        $clock->set(new DateTimeImmutable('2026-01-01T00:10:00+00:00'));

        // Then
        $this->expectException(InvalidChallengeException::class);
        $manager->consumeForRefresh($challenge->value, 'session-A');
    }

    #[Test]
    public function itRejectsARefreshChallengeIssuedForAnotherSession(): void
    {
        // Given
        $manager = $this->createManager();
        $challenge = $manager->issueForRefresh('session-A');

        // Then
        $this->expectException(InvalidChallengeException::class);

        // When consumed for a different session
        $manager->consumeForRefresh($challenge->value, 'session-B');
    }

    #[Test]
    public function itRejectsARegistrationChallengeIssuedForAnotherUser(): void
    {
        // Given a challenge issued at the login of "mallory"
        $manager = $this->createManager();
        $challenge = $manager->issueForRegistration('mallory');

        // Then
        $this->expectException(InvalidChallengeException::class);

        // When consumed for the registration of "alice"
        $manager->consumeForRegistration($challenge->value, 'alice');
    }

    #[Test]
    public function itRejectsARefreshChallengeForARegistration(): void
    {
        // Given a refresh challenge for a session named after a user
        $manager = $this->createManager();
        $challenge = $manager->issueForRefresh('alice');

        // Then
        $this->expectException(InvalidChallengeException::class);

        // When consumed for the registration of that user
        $manager->consumeForRegistration($challenge->value, 'alice');
    }

    #[Test]
    public function itRejectsARegistrationChallengeForARefresh(): void
    {
        // Given a registration challenge for a user named after a session
        $manager = $this->createManager();
        $challenge = $manager->issueForRegistration('session-A');

        // Then
        $this->expectException(InvalidChallengeException::class);

        // When consumed for the refresh of that session
        $manager->consumeForRefresh($challenge->value, 'session-A');
    }

    #[Test]
    public function itSpendsAChallengePresentedForTheWrongSubject(): void
    {
        // Given a challenge presented once for the wrong session
        $manager = $this->createManager();
        $challenge = $manager->issueForRefresh('session-A');

        try {
            $manager->consumeForRefresh($challenge->value, 'session-B');
            static::fail('The challenge should have been rejected.');
        } catch (InvalidChallengeException) {
        }

        // Then
        $this->expectException(InvalidChallengeException::class);

        // When presented again for the right session
        $manager->consumeForRefresh($challenge->value, 'session-A');
    }

    #[Test]
    public function itAppliesTheTtlOverrideToARefreshChallenge(): void
    {
        // Given
        $clock = new FixedClock(new DateTimeImmutable('2026-01-01T00:00:00+00:00'));
        $manager = new ChallengeManager(new InMemoryChallengeStore($clock), $clock, 300);
        $now = $clock->now()
            ->getTimestamp();

        // When / Then
        static::assertSame($now + 900, $manager->issueForRefresh('session-A', 900)->expiresAt);
        static::assertSame($now + 300, $manager->issueForRefresh('session-A')->expiresAt);
        static::assertSame($now + 300, $manager->issueForRegistration('alice')->expiresAt);
    }

    private function createManager(): ChallengeManager
    {
        $clock = new FixedClock(new DateTimeImmutable('2026-01-01T00:00:00+00:00'));

        return new ChallengeManager(new InMemoryChallengeStore($clock), $clock, 300);
    }
}
