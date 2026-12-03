<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Tests\Unit\Challenge;

use DateTimeImmutable;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\DbscBundle\Challenge\Challenge;
use SpomkyLabs\DbscBundle\Challenge\InMemoryChallengeStore;
use SpomkyLabs\DbscBundle\Tests\FixedClock;

/**
 * @internal
 */
final class InMemoryChallengeStoreTest extends TestCase
{
    private const NOW = 1_800_000_000;

    #[Test]
    public function itHandsAChallengeOutOnce(): void
    {
        // Given a stored challenge
        $store = new InMemoryChallengeStore(new FixedClock(new DateTimeImmutable('@' . self::NOW)));
        $challenge = new Challenge('value', self::NOW + 300, 'sid');
        $store->save($challenge);

        // When / Then the first consumption returns it and the second finds nothing
        static::assertSame($challenge, $store->consume('value'));
        static::assertNull($store->consume('value'));
    }

    #[Test]
    public function itDoesNotHandAnExpiredChallengeOut(): void
    {
        // Given a challenge that expires right now
        $store = new InMemoryChallengeStore(new FixedClock(new DateTimeImmutable('@' . self::NOW)));
        $store->save(new Challenge('value', self::NOW, 'sid'));

        // When / Then
        static::assertNull($store->consume('value'));
    }
}
