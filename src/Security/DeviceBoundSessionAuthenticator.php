<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Security;

use Psr\Clock\ClockInterface;
use SpomkyLabs\DbscBundle\Session\BoundCookieToken;
use SpomkyLabs\DbscBundle\Session\SessionBinding;
use SpomkyLabs\DbscBundle\Session\SessionBindingRepository;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Core\Exception\CustomUserMessageAuthenticationException;
use Symfony\Component\Security\Core\User\UserInterface;
use Symfony\Component\Security\Core\User\UserProviderInterface;
use Symfony\Component\Security\Http\Authenticator\AbstractAuthenticator;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\Passport;
use Symfony\Component\Security\Http\Authenticator\Passport\SelfValidatingPassport;

/**
 * Authenticates a request from the device-bound cookie, fully replacing the long-lived
 * session cookie. The cookie value is the rotating token recorded in the session binding;
 * possession alone is not enough to keep the session alive, because the browser must
 * periodically re-prove possession of the device key through the refresh endpoint to obtain
 * the next token.
 *
 * The token is only honoured within its own lifetime (its issue time plus the cookie lifetime and
 * a small leeway) and within the binding's session lifetime. Both are enforced here, on the
 * server: a copied cookie ignores the expiry the browser was given, and the refresh endpoint
 * cannot end a session whose legitimate browser has stopped refreshing.
 *
 * This is agnostic to how the user originally logged in: the binding stores the user
 * identifier captured at registration (set by whatever authenticator handled the login:
 * password, WebAuthn, SSO…), and the user is reloaded from the firewall's user provider.
 */
final class DeviceBoundSessionAuthenticator extends AbstractAuthenticator
{
    /**
     * Passport attribute carrying the resolved {@see SessionBinding} from authenticate() to
     * createToken().
     */
    private const BINDING_ATTRIBUTE = 'dbsc.binding';

    /**
     * @param UserProviderInterface<UserInterface> $userProvider
     * @param int $cookieLifetime lifetime of a bound-cookie token, in seconds
     * @param int $cookieLeeway grace period after the cookie lifetime, in seconds, absorbing network
     *                          latency and clock drift between nodes
     * @param int|null $sessionLifetime lifetime of the binding, in seconds; null never expires
     */
    public function __construct(
        private readonly SessionBindingRepository $bindings,
        private readonly UserProviderInterface $userProvider,
        private readonly string $cookieName,
        private readonly TokenStorageInterface $tokenStorage,
        private readonly ClockInterface $clock,
        private readonly int $cookieLifetime,
        private readonly int $cookieLeeway,
        private readonly ?int $sessionLifetime,
    ) {
    }

    /**
     * Lazy, remember-me-like: false when a token is already established for the request (e.g.
     * restored from the session) so a live full session keeps IS_AUTHENTICATED_FULLY; null (lazy)
     * when only the bound cookie is present, authenticating when nothing else did.
     */
    public function supports(Request $request): ?bool
    {
        if ($this->tokenStorage->getToken() !== null) {
            return false;
        }

        return $request->cookies->has($this->cookieName) ? null : false;
    }

    public function authenticate(Request $request): Passport
    {
        $token = (string) $request->cookies->get($this->cookieName, '');
        $binding = $token === '' ? null : $this->bindings->findByCookieToken($token);
        if ($binding === null || $binding->userIdentifier === null || ! $this->isLive($token, $binding)) {
            throw new CustomUserMessageAuthenticationException('Invalid device-bound session.');
        }

        $passport = new SelfValidatingPassport(
            new UserBadge($binding->userIdentifier, $this->userProvider->loadUserByIdentifier(...)),
        );
        $passport->setAttribute(self::BINDING_ATTRIBUTE, $binding);

        return $passport;
    }

    /**
     * Produces a remembered-level token: a device-bound re-authentication grants
     * IS_AUTHENTICATED_REMEMBERED, never IS_AUTHENTICATED_FULLY. The token records whether the
     * session is actually device-bound (see {@see DeviceBoundSessionToken::isDeviceBound()}).
     */
    public function createToken(Passport $passport, string $firewallName): TokenInterface
    {
        $binding = $passport->getAttribute(self::BINDING_ATTRIBUTE);
        $deviceBound = $binding instanceof SessionBinding && $binding->isDeviceBound();

        return new DeviceBoundSessionToken($passport->getUser(), $firewallName, $deviceBound);
    }

    public function onAuthenticationSuccess(Request $request, TokenInterface $token, string $firewallName): null
    {
        return null;
    }

    public function onAuthenticationFailure(Request $request, AuthenticationException $exception): null
    {
        return null;
    }

    /**
     * Whether the matched token is still within its own lifetime and its binding within the
     * session lifetime. A token that carries no issue time is refused.
     */
    private function isLive(string $token, SessionBinding $binding): bool
    {
        $issuedAt = BoundCookieToken::issuedAt($token);
        if ($issuedAt === null) {
            return false;
        }

        $now = $this->clock->now()
            ->getTimestamp();

        return $now < $issuedAt + $this->cookieLifetime + $this->cookieLeeway
            && ! $binding->isExpired($this->sessionLifetime, $now);
    }
}
