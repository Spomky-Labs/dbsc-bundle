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
 * On a stateful firewall the resulting token is stored in the HTTP session. Such a session is not
 * trusted on its own: as long as the session token is a {@see DeviceBoundSessionToken}, the bound
 * cookie is verified again on every request and the token is dropped as soon as the cookie is
 * missing, stale or expired. A copied session cookie is therefore worth no more than the bound
 * cookie it was derived from. A session opened by an interactive login is left untouched.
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
     * Request attribute recording that {@see supports()} already ran once for the request.
     */
    private const PROBED = '_dbsc_authenticator_probed';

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
     * Lazy, remember-me-like. Returns:
     *  - null (lazy) when the established token is a {@see DeviceBoundSessionToken} restored from
     *    the session: it must be verified against the bound cookie again, cookie present or not;
     *  - false when any other token is established (e.g. an interactive login restored from the
     *    session), so a live full session keeps IS_AUTHENTICATED_FULLY;
     *  - null (lazy) when no token is established and the bound cookie is present.
     *
     * With no token and no bound cookie there is normally nothing to do. On a lazy firewall,
     * however, this method is first called before the session token is loaded, then called again
     * once it is: a session holding a device-bound token and sent without the bound cookie would
     * be skipped for good if the first call answered false. So when the request carries a session,
     * the first call stays undecided (null) and only the second one, which sees the real token,
     * answers false.
     */
    public function supports(Request $request): ?bool
    {
        $token = $this->tokenStorage->getToken();
        if ($token instanceof DeviceBoundSessionToken) {
            return null;
        }

        if ($token !== null) {
            return false;
        }

        if ($request->cookies->has($this->cookieName)) {
            return null;
        }

        if ($request->attributes->has(self::PROBED) || ! $request->hasPreviousSession()) {
            return false;
        }

        $request->attributes->set(self::PROBED, true);

        return null;
    }

    public function authenticate(Request $request): Passport
    {
        $token = (string) $request->cookies->get($this->cookieName, '');
        $binding = $token === '' ? null : $this->bindings->findByCookieToken(BoundCookieToken::hash($token));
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

        $token = new DeviceBoundSessionToken($passport->getUser(), $firewallName, $deviceBound);
        if ($binding instanceof SessionBinding) {
            $token->setAttribute(DeviceBoundSessionToken::SESSION_IDENTIFIER, $binding->sessionIdentifier);
        }

        return $token;
    }

    public function onAuthenticationSuccess(Request $request, TokenInterface $token, string $firewallName): null
    {
        return null;
    }

    /**
     * Drops a device-bound token restored from the session when the bound cookie that should back
     * it failed verification, so the request continues unauthenticated and the session stops
     * carrying the authentication.
     */
    public function onAuthenticationFailure(Request $request, AuthenticationException $exception): null
    {
        if ($this->tokenStorage->getToken() instanceof DeviceBoundSessionToken) {
            $this->tokenStorage->setToken(null);
        }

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
