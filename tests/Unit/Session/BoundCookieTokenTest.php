<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Tests\Unit\Session;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\DbscBundle\Session\BoundCookieToken;

/**
 * @internal
 */
final class BoundCookieTokenTest extends TestCase
{
    #[Test]
    public function itCarriesItsIssueTime(): void
    {
        // When
        $token = BoundCookieToken::create('random-part', 1_800_000_000);

        // Then
        static::assertSame('random-part.1800000000', $token);
        static::assertSame(1_800_000_000, BoundCookieToken::issuedAt($token));
    }

    #[Test]
    public function itReadsTheIssueTimeAfterTheLastSeparator(): void
    {
        // Given a random part that itself contains the separator (e.g. from a custom generator)
        $token = BoundCookieToken::create('a.b.c', 42);

        // Then
        static::assertSame(42, BoundCookieToken::issuedAt($token));
    }

    #[Test]
    #[DataProvider('tokensWithoutIssueTime')]
    public function itFindsNoIssueTimeInALegacyOrMalformedToken(string $token): void
    {
        // Then
        static::assertNull(BoundCookieToken::issuedAt($token));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function tokensWithoutIssueTime(): iterable
    {
        yield 'legacy token' => ['Xq3vV0mJ4kq8b8Q9cH1ZrT2uW5yA7dE6fG0hI3jK4lM'];
        yield 'empty' => [''];
        yield 'empty issue time' => ['random.'];
        yield 'non-numeric issue time' => ['random.12a4'];
        yield 'negative issue time' => ['random.-5'];
        yield 'oversized issue time' => ['random.1234567890123456789'];
    }
}
