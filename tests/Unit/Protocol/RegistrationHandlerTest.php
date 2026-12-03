<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Tests\Unit\Protocol;

use DateTimeImmutable;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\DbscBundle\Challenge\ChallengeManagerInterface;
use SpomkyLabs\DbscBundle\Jwt\DeviceProof;
use SpomkyLabs\DbscBundle\Jwt\DeviceProofVerifierInterface;
use SpomkyLabs\DbscBundle\Protocol\RegistrationHandler;
use SpomkyLabs\DbscBundle\Protocol\SessionConfigFactoryInterface;
use SpomkyLabs\DbscBundle\Protocol\TokenGeneratorInterface;
use SpomkyLabs\DbscBundle\Session\BoundCookieToken;
use SpomkyLabs\DbscBundle\Session\InMemorySessionBindingRepository;
use SpomkyLabs\DbscBundle\Tests\FixedClock;

/**
 * @internal
 */
final class RegistrationHandlerTest extends TestCase
{
    private const NOW = 1_800_000_000;

    #[Test]
    public function itIssuesAFirstCookieTokenStampedWithItsIssueTime(): void
    {
        // Given
        $repository = new InMemorySessionBindingRepository();
        $verifier = static::createStub(DeviceProofVerifierInterface::class);
        $verifier->method('verifyRegistration')
            ->willReturn(new DeviceProof([
                'kty' => 'EC',
            ], [
                'jti' => 'challenge',
            ]));
        $tokens = static::createStub(TokenGeneratorInterface::class);
        $tokens->method('generate')
            ->willReturnOnConsecutiveCalls('sid', 'random');
        $handler = new RegistrationHandler(
            $verifier,
            static::createStub(ChallengeManagerInterface::class),
            $repository,
            static::createStub(SessionConfigFactoryInterface::class),
            $tokens,
            new FixedClock(new DateTimeImmutable('@' . self::NOW)),
        );

        // When
        $issued = $handler->register('proof', 'alice', 'https://example.com');

        // Then the token carries the registration time and is the one recorded in the binding
        static::assertSame(BoundCookieToken::create('random', self::NOW), $issued->cookieValue);
        static::assertSame(self::NOW, $repository->findByCookieToken($issued->cookieValue)?->createdAt);
    }
}
