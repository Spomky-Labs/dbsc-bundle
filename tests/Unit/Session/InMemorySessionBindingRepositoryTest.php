<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Tests\Unit\Session;

use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\DbscBundle\Session\BoundCookieToken;
use SpomkyLabs\DbscBundle\Session\InMemorySessionBindingRepository;
use SpomkyLabs\DbscBundle\Session\SessionBinding;

/**
 * @internal
 */
final class InMemorySessionBindingRepositoryTest extends TestCase
{
    #[Test]
    public function itFindsABindingByTheDigestOfItsCookieTokenOnly(): void
    {
        // Given a binding recording the digest of its cookie token
        $cookie = BoundCookieToken::create('tok-1', 1_800_000_000);
        $repository = new InMemorySessionBindingRepository();
        $repository->save(new SessionBinding('sid-1', [
            'kty' => 'EC',
        ], 'alice', 1_800_000_000, BoundCookieToken::hash($cookie)));

        // When / Then the digest finds it, the cookie value itself does not
        static::assertSame('sid-1', $repository->findByCookieToken(BoundCookieToken::hash($cookie))?->sessionIdentifier);
        static::assertNull($repository->findByCookieToken($cookie));
    }

    #[Test]
    public function itDeletesEveryBindingOfAUser(): void
    {
        // Given two devices of "alice" and one of "bob"
        $repository = new InMemorySessionBindingRepository();
        $repository->save(new SessionBinding('alice-1', [
            'kty' => 'EC',
        ], 'alice'));
        $repository->save(new SessionBinding('alice-2', [
            'kty' => 'EC',
        ], 'alice'));
        $repository->save(new SessionBinding('bob-1', [
            'kty' => 'EC',
        ], 'bob'));

        // When
        $repository->deleteByUserIdentifier('alice');

        // Then only her bindings are gone
        static::assertNull($repository->findBySessionIdentifier('alice-1'));
        static::assertNull($repository->findBySessionIdentifier('alice-2'));
        static::assertInstanceOf(SessionBinding::class, $repository->findBySessionIdentifier('bob-1'));
    }

    #[Test]
    public function itRotatesTheCookieTokenOfAnExistingBindingOnly(): void
    {
        // Given a repository holding one binding
        $repository = new InMemorySessionBindingRepository();
        $repository->save(new SessionBinding('sid', [
            'kty' => 'EC',
        ], 'alice', 1, 'old-digest'));

        // When
        $rotated = $repository->rotateCookieToken('sid', 'new-digest');
        $created = $repository->rotateCookieToken('unknown', 'other-digest');

        // Then the known binding is updated and no binding is created for the unknown session
        static::assertTrue($rotated);
        static::assertSame('new-digest', $repository->findBySessionIdentifier('sid')?->cookieToken);
        static::assertSame('alice', $repository->findBySessionIdentifier('sid')?->userIdentifier);
        static::assertFalse($created);
        static::assertNull($repository->findBySessionIdentifier('unknown'));
    }
}
