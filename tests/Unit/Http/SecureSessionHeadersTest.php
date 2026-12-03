<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Tests\Unit\Http;

use InvalidArgumentException;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\DbscBundle\Http\SecureSessionHeaders;

/**
 * @internal
 */
final class SecureSessionHeadersTest extends TestCase
{
    #[Test]
    public function itFormatsTheChallengeWithItsSessionIdentifier(): void
    {
        // When
        $value = SecureSessionHeaders::challengeValue('challenge-1', 'session-1');

        // Then
        static::assertSame('"challenge-1";id="session-1"', $value);
    }

    #[Test]
    public function itEscapesQuotesAndBackslashesInAString(): void
    {
        // When
        $value = SecureSessionHeaders::quotedString('a"b\\c');

        // Then
        static::assertSame('"a\\"b\\\\c"', $value);
    }

    #[Test]
    public function itKeepsASessionIdentifierFromAddingParametersToTheChallenge(): void
    {
        // When
        $value = SecureSessionHeaders::challengeValue('challenge-1', 'x";injected="1');

        // Then the whole identifier stays inside the id string
        static::assertSame('"challenge-1";id="x\\";injected=\\"1"', $value);
    }

    #[Test]
    public function itRefusesAStringOutsidePrintableAscii(): void
    {
        // Then
        $this->expectException(InvalidArgumentException::class);

        // When
        SecureSessionHeaders::quotedString("caf\u{e9}");
    }
}
