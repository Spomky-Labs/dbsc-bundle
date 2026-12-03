<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Tests\Unit\EventListener;

use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\DbscBundle\EventListener\DeviceBoundSessionLogoutListener;
use SpomkyLabs\DbscBundle\Http\BoundCookieFactory;
use SpomkyLabs\DbscBundle\Security\DeviceBoundSessionToken;
use SpomkyLabs\DbscBundle\Session\BoundCookieToken;
use SpomkyLabs\DbscBundle\Session\InMemorySessionBindingRepository;
use SpomkyLabs\DbscBundle\Session\SessionBinding;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\User\InMemoryUser;
use Symfony\Component\Security\Http\Event\LogoutEvent;

/**
 * @internal
 */
final class DeviceBoundSessionLogoutListenerTest extends TestCase
{
    private const COOKIE = 'dbsc_session';

    #[Test]
    public function itDeletesTheBindingOfThePresentedCookieAndClearsIt(): void
    {
        // Given a binding whose current cookie is sent with the logout request
        $cookie = BoundCookieToken::create('tok-1', 1_800_000_000);
        $repository = $this->repositoryWith('sid-1', $cookie);
        $request = new Request([], [], [], [
            self::COOKIE => $cookie,
        ]);
        $event = new LogoutEvent($request, null);
        $event->setResponse(new Response());

        // When
        $this->listener($repository)
            ->onLogout($event);

        // Then the binding is gone and the cookie is cleared from the browser
        static::assertNull($repository->findBySessionIdentifier('sid-1'));
        $cookies = $event->getResponse()?->headers->getCookies() ?? [];
        static::assertCount(1, $cookies);
        static::assertSame('', $cookies[0]->getValue());
    }

    #[Test]
    public function itDeletesTheBindingOfADeviceBoundTokenWhenTheCookieIsNotSent(): void
    {
        // Given a user authenticated from a device-bound cookie that has since expired in the browser
        $repository = $this->repositoryWith('sid-1', BoundCookieToken::create('tok-1', 1_800_000_000));
        $token = new DeviceBoundSessionToken(new InMemoryUser('alice', null), 'main');
        $token->setAttribute(DeviceBoundSessionToken::SESSION_IDENTIFIER, 'sid-1');

        // When logging out without the bound cookie
        $this->listener($repository)
            ->onLogout(new LogoutEvent(new Request(), $token));

        // Then the binding is deleted all the same
        static::assertNull($repository->findBySessionIdentifier('sid-1'));
    }

    #[Test]
    public function itDeletesTheBindingRegisteredFromTheHttpSessionWhenTheCookieIsNotSent(): void
    {
        // Given an interactive session that registered a binding, logging out without the bound cookie
        $repository = $this->repositoryWith('sid-1', BoundCookieToken::create('tok-1', 1_800_000_000));
        $session = new Session(new MockArraySessionStorage());
        $session->set(SessionBinding::sessionAttribute(self::COOKIE), 'sid-1');
        $request = new Request([], [], [], [
            $session->getName() => 'session-id',
        ]);
        $request->setSession($session);

        // When
        $this->listener($repository)
            ->onLogout(new LogoutEvent($request, static::createStub(TokenInterface::class)));

        // Then
        static::assertNull($repository->findBySessionIdentifier('sid-1'));
    }

    #[Test]
    public function itLeavesOtherBindingsAlone(): void
    {
        // Given another device's binding for the same user
        $repository = $this->repositoryWith('sid-other', BoundCookieToken::create('tok-other', 1_800_000_000));
        $token = new DeviceBoundSessionToken(new InMemoryUser('alice', null), 'main');
        $token->setAttribute(DeviceBoundSessionToken::SESSION_IDENTIFIER, 'sid-1');

        // When this device logs out
        $this->listener($repository)
            ->onLogout(new LogoutEvent(new Request(), $token));

        // Then the other device stays signed in
        static::assertNotNull($repository->findBySessionIdentifier('sid-other'));
    }

    private function listener(InMemorySessionBindingRepository $repository): DeviceBoundSessionLogoutListener
    {
        return new DeviceBoundSessionLogoutListener($repository, new BoundCookieFactory([
            'name' => self::COOKIE,
            'path' => '/',
            'domain' => null,
            'secure' => true,
            'http_only' => true,
            'same_site' => 'lax',
            'lifetime' => 600,
        ]));
    }

    private function repositoryWith(string $sessionIdentifier, string $cookieToken): InMemorySessionBindingRepository
    {
        $repository = new InMemorySessionBindingRepository();
        $repository->save(new SessionBinding($sessionIdentifier, [
            'kty' => 'EC',
        ], 'alice', 1_800_000_000, BoundCookieToken::hash($cookieToken)));

        return $repository;
    }
}
