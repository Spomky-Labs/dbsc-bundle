<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\EventListener;

use function is_string;
use SpomkyLabs\DbscBundle\Http\BoundCookieFactoryInterface;
use SpomkyLabs\DbscBundle\Security\DeviceBoundSessionToken;
use SpomkyLabs\DbscBundle\Session\BoundCookieToken;
use SpomkyLabs\DbscBundle\Session\SessionBinding;
use SpomkyLabs\DbscBundle\Session\SessionBindingRepository;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Security\Http\Event\LogoutEvent;

/**
 * Clears the device-bound credential on logout, the analogue of remember-me clearing its cookie
 * and deleting its persistent token: the binding is deleted from the repository so the cookie can
 * no longer be refreshed (the refresh endpoint then terminates the session), and the cookie is
 * cleared from the browser. Wired automatically per firewall by the security factory.
 *
 * The binding to delete is found from every trace the logout request carries, not only the bound
 * cookie (which the browser does not send once it has expired): the cookie itself, the security
 * token when the user was authenticated from a device-bound cookie, and the HTTP session the
 * binding was registered from. Without this, a logout made while the cookie is expired would leave
 * a binding the device could still refresh.
 */
final readonly class DeviceBoundSessionLogoutListener
{
    public function __construct(
        private SessionBindingRepository $bindings,
        private BoundCookieFactoryInterface $cookieFactory,
    ) {
    }

    public function onLogout(LogoutEvent $event): void
    {
        foreach ($this->sessionIdentifiers($event, $event->getRequest()) as $sessionIdentifier) {
            $this->bindings->deleteBySessionIdentifier($sessionIdentifier);
        }

        $event->getResponse()
            ?->headers->setCookie($this->cookieFactory->clear());
    }

    /**
     * @return list<string>
     */
    private function sessionIdentifiers(LogoutEvent $event, Request $request): array
    {
        $candidates = [];

        $cookie = (string) $request->cookies->get($this->cookieFactory->name(), '');
        if ($cookie !== '') {
            $candidates[] = $this->bindings->findByCookieToken(BoundCookieToken::hash($cookie))?->sessionIdentifier;
        }

        $token = $event->getToken();
        if ($token instanceof DeviceBoundSessionToken) {
            $candidates[] = $token->getAttributes()[DeviceBoundSessionToken::SESSION_IDENTIFIER] ?? null;
        }

        if ($request->hasPreviousSession()) {
            $candidates[] = $request->getSession()
                ->get(SessionBinding::sessionAttribute($this->cookieFactory->name()));
        }

        $identifiers = [];
        foreach ($candidates as $candidate) {
            if (is_string($candidate) && $candidate !== '') {
                $identifiers[$candidate] = $candidate;
            }
        }

        return array_values($identifiers);
    }
}
