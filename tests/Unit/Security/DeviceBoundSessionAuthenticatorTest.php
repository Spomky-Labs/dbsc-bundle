<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Tests\Unit\Security;

use DateTimeImmutable;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\DbscBundle\Jwt\DeviceProof;
use SpomkyLabs\DbscBundle\Security\DeviceBoundSessionAuthenticator;
use SpomkyLabs\DbscBundle\Security\DeviceBoundSessionToken;
use SpomkyLabs\DbscBundle\Session\BoundCookieToken;
use SpomkyLabs\DbscBundle\Session\InMemorySessionBindingRepository;
use SpomkyLabs\DbscBundle\Session\SessionBinding;
use SpomkyLabs\DbscBundle\Tests\FixedClock;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorage;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Core\User\InMemoryUser;
use Symfony\Component\Security\Core\User\UserProviderInterface;

/**
 * @internal
 */
final class DeviceBoundSessionAuthenticatorTest extends TestCase
{
    private const COOKIE = '__Host-Http-dbsc_session';

    private const NOW = 1_800_000_000;

    private const COOKIE_LIFETIME = 600;

    private const COOKIE_LEEWAY = 30;

    #[Test]
    public function itLazilySupportsTheBoundCookieWhenNothingElseAuthenticated(): void
    {
        // Given no token is already established for the request
        $authenticator = $this->createAuthenticator(new InMemorySessionBindingRepository());

        // Then the bound cookie is supported lazily (null), and an absent cookie is skipped
        static::assertNull($authenticator->supports($this->requestWithCookie('whatever')));
        static::assertFalse($authenticator->supports(new Request()));
    }

    #[Test]
    public function itDoesNotOverrideATokenAlreadyEstablished(): void
    {
        // Given a token already established for the request (e.g. restored from the session)
        $tokenStorage = new TokenStorage();
        $tokenStorage->setToken(new UsernamePasswordToken(new InMemoryUser('alice', null), 'main'));
        $authenticator = $this->createAuthenticator(new InMemorySessionBindingRepository(), $tokenStorage);

        // Then the device-bound authenticator stays out of the way even with the cookie present
        static::assertFalse($authenticator->supports($this->requestWithCookie('whatever')));
    }

    #[Test]
    public function itVerifiesADeviceBoundSessionTokenAgainEvenWithoutTheCookie(): void
    {
        // Given a device-bound token restored from the session
        $tokenStorage = new TokenStorage();
        $tokenStorage->setToken(new DeviceBoundSessionToken(new InMemoryUser('alice', null), 'main'));
        $authenticator = $this->createAuthenticator(new InMemorySessionBindingRepository(), $tokenStorage);

        // Then the authenticator takes the request, with or without the bound cookie
        static::assertNull($authenticator->supports($this->requestWithCookie('whatever')));
        static::assertNull($authenticator->supports(new Request()));
    }

    #[Test]
    public function itStaysUndecidedOnceWhenASessionMayHoldADeviceBoundToken(): void
    {
        // Given a request carrying a session cookie but no bound cookie, before the session token is loaded
        $authenticator = $this->createAuthenticator(new InMemorySessionBindingRepository());
        $request = new Request([], [], [], [
            'PHPSESSID' => 'abc',
        ]);
        $session = new Session(new MockArraySessionStorage());
        $session->setName('PHPSESSID');
        $request->setSession($session);

        // Then the first call stays undecided, and the second (token loaded, none found) declines
        static::assertNull($authenticator->supports($request));
        static::assertFalse($authenticator->supports($request));
    }

    #[Test]
    public function itDropsADeviceBoundSessionTokenWhenTheCookieFailsVerification(): void
    {
        // Given a device-bound token restored from the session
        $tokenStorage = new TokenStorage();
        $tokenStorage->setToken(new DeviceBoundSessionToken(new InMemoryUser('alice', null), 'main'));
        $authenticator = $this->createAuthenticator(new InMemorySessionBindingRepository(), $tokenStorage);

        // When the bound cookie fails verification
        $authenticator->onAuthenticationFailure(new Request(), new AuthenticationException());

        // Then the request continues unauthenticated
        static::assertNull($tokenStorage->getToken());
    }

    #[Test]
    public function itCarriesTheBindingIdentifierOnTheToken(): void
    {
        // Given
        $token = BoundCookieToken::create('tok-1', self::NOW - 100);
        $authenticator = $this->createAuthenticator($this->repositoryWith($token));

        // When
        $passport = $authenticator->authenticate($this->requestWithCookie($token));
        $securityToken = $authenticator->createToken($passport, 'main');

        // Then logout can find the binding from the token alone
        static::assertSame('sid', $securityToken->getAttribute(DeviceBoundSessionToken::SESSION_IDENTIFIER));
    }

    #[Test]
    public function itAuthenticatesTheUserBoundToTheCookieToken(): void
    {
        // Given a binding whose rotating cookie token was issued 100 seconds ago, regardless of the original login
        $token = BoundCookieToken::create('tok-1', self::NOW - 100);
        $authenticator = $this->createAuthenticator($this->repositoryWith($token));

        // When
        $passport = $authenticator->authenticate($this->requestWithCookie($token));

        // Then the user bound to the cookie is resolved from the firewall's provider
        static::assertSame('alice', $passport->getUser()->getUserIdentifier());
    }

    #[Test]
    public function itFlagsTheTokenAsDeviceBoundForABoundSession(): void
    {
        // Given a binding with a real device key
        $cookie = BoundCookieToken::create('tok-1', self::NOW - 100);
        $repository = new InMemorySessionBindingRepository();
        $repository->save(new SessionBinding('sid', [
            'kty' => 'EC',
        ], 'alice', self::NOW - 100, BoundCookieToken::hash($cookie)));
        $authenticator = $this->createAuthenticator($repository);

        // When
        $passport = $authenticator->authenticate($this->requestWithCookie($cookie));
        $token = $authenticator->createToken($passport, 'main');

        // Then
        static::assertInstanceOf(DeviceBoundSessionToken::class, $token);
        static::assertTrue($token->isDeviceBound());
    }

    #[Test]
    public function itFlagsTheTokenAsUnboundForASessionRegisteredWithNone(): void
    {
        // Given a binding recorded with the "none" placeholder key
        $cookie = BoundCookieToken::create('tok-1', self::NOW - 100);
        $repository = new InMemorySessionBindingRepository();
        $repository->save(new SessionBinding('sid', DeviceProof::UNBOUND_KEY, 'alice', self::NOW - 100, BoundCookieToken::hash($cookie)));
        $authenticator = $this->createAuthenticator($repository);

        // When
        $passport = $authenticator->authenticate($this->requestWithCookie($cookie));
        $token = $authenticator->createToken($passport, 'main');

        // Then the application can tell the session carries no cookie-theft protection
        static::assertInstanceOf(DeviceBoundSessionToken::class, $token);
        static::assertFalse($token->isDeviceBound());
        static::assertFalse(unserialize(serialize($token))->isDeviceBound());
    }

    #[Test]
    public function itAcceptsATokenWithinTheLeewayAfterItsLifetime(): void
    {
        // Given a token whose lifetime ended, but whose leeway has one second left
        $token = BoundCookieToken::create('tok-1', self::NOW - self::COOKIE_LIFETIME - self::COOKIE_LEEWAY + 1);
        $authenticator = $this->createAuthenticator($this->repositoryWith($token));

        // When
        $passport = $authenticator->authenticate($this->requestWithCookie($token));

        // Then
        static::assertSame('alice', $passport->getUser()->getUserIdentifier());
    }

    #[Test]
    public function itRejectsATokenPastItsLifetimeEvenIfStillCurrent(): void
    {
        // Given a copied cookie replayed while the legitimate browser is idle: the token is still the binding's current one, but its lifetime and leeway have passed
        $token = BoundCookieToken::create('tok-1', self::NOW - self::COOKIE_LIFETIME - self::COOKIE_LEEWAY);
        $authenticator = $this->createAuthenticator($this->repositoryWith($token));

        // Then
        $this->expectException(AuthenticationException::class);

        // When
        $authenticator->authenticate($this->requestWithCookie($token));
    }

    #[Test]
    public function itRejectsATokenWithoutAnIssueTime(): void
    {
        // Given a binding whose token was issued before tokens carried their issue time
        $authenticator = $this->createAuthenticator($this->repositoryWith('tok-1'));

        // Then
        $this->expectException(AuthenticationException::class);

        // When
        $authenticator->authenticate($this->requestWithCookie('tok-1'));
    }

    #[Test]
    public function itRejectsAFreshTokenOfABindingPastItsSessionLifetime(): void
    {
        // Given a fresh token on a binding created 3600 seconds ago, with a 3600-second session lifetime
        $token = BoundCookieToken::create('tok-1', self::NOW - 10);
        $repository = $this->repositoryWith($token, self::NOW - 3600);
        $authenticator = $this->createAuthenticator($repository, sessionLifetime: 3600);

        // Then
        $this->expectException(AuthenticationException::class);

        // When
        $authenticator->authenticate($this->requestWithCookie($token));
    }

    #[Test]
    public function itRejectsAnUnknownCookieToken(): void
    {
        // Given
        $authenticator = $this->createAuthenticator(new InMemorySessionBindingRepository());

        // Then
        $this->expectException(AuthenticationException::class);

        // When
        $authenticator->authenticate($this->requestWithCookie(BoundCookieToken::create('unknown', self::NOW)));
    }

    private function createAuthenticator(
        InMemorySessionBindingRepository $repository,
        ?TokenStorageInterface $tokenStorage = null,
        ?int $sessionLifetime = null,
    ): DeviceBoundSessionAuthenticator {
        $provider = static::createStub(UserProviderInterface::class);
        $provider->method('loadUserByIdentifier')
            ->willReturn(new InMemoryUser('alice', null));

        return new DeviceBoundSessionAuthenticator(
            $repository,
            $provider,
            self::COOKIE,
            $tokenStorage ?? new TokenStorage(),
            new FixedClock(new DateTimeImmutable('@' . self::NOW)),
            self::COOKIE_LIFETIME,
            self::COOKIE_LEEWAY,
            $sessionLifetime,
        );
    }

    private function repositoryWith(string $cookieToken, int $createdAt = self::NOW - 100): InMemorySessionBindingRepository
    {
        $repository = new InMemorySessionBindingRepository();
        $repository->save(new SessionBinding('sid', [
            'kty' => 'EC',
        ], 'alice', $createdAt, BoundCookieToken::hash($cookieToken)));

        return $repository;
    }

    private function requestWithCookie(string $value): Request
    {
        return new Request([], [], [], [
            self::COOKIE => $value,
        ]);
    }
}
