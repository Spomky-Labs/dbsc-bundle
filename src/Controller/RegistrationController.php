<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Controller;

use Psr\Clock\ClockInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;
use SpomkyLabs\DbscBundle\Exception\DbscException;
use SpomkyLabs\DbscBundle\Http\BoundCookieFactoryInterface;
use SpomkyLabs\DbscBundle\Http\SecureSessionHeaders;
use SpomkyLabs\DbscBundle\Protocol\ChallengePreprovisionerInterface;
use SpomkyLabs\DbscBundle\Protocol\NullChallengePreprovisioner;
use SpomkyLabs\DbscBundle\Protocol\RegistrationHandlerInterface;
use SpomkyLabs\DbscBundle\Session\SessionBinding;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Security\Core\Authentication\Token\RememberMeToken;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;

/**
 * DBSC registration endpoint (StartSession). The browser sends the registration proof (a JWS
 * embedding the device public key) in the `Secure-Session-Response` header, while still
 * carrying the authenticated session cookie. The proof is read from that header only, as the
 * specification defines no request body.
 *
 * A successful registration is handed to the {@see ChallengePreprovisionerInterface}, which may
 * attach the first refresh challenge to the response so the browser skips the unsigned first
 * request of its first refresh.
 *
 * Registration turns the current authentication into a durable, device-bound credential, so it is
 * only granted to the interactive login that was just performed: an unauthenticated request is
 * refused, and so is one authenticated by a remembered credential (remember-me, or a device-bound
 * cookie), which could otherwise be used to bind a second key and outlive the first. The handler
 * further requires the challenge issued at that user's login.
 *
 * The origin the proof audience is checked against, and the one announced in the session
 * configuration, is the configured `origin` of the firewall. Without it, it is taken from the
 * request host, which is only safe when the application restricts the hosts it answers to.
 *
 * When the request belongs to an HTTP session, the identifier of the new binding is remembered in
 * it so logout can delete the binding even if the bound cookie is not sent.
 */
final readonly class RegistrationController
{
    public function __construct(
        private RegistrationHandlerInterface $handler,
        private BoundCookieFactoryInterface $cookieFactory,
        private TokenStorageInterface $tokenStorage,
        private ClockInterface $clock,
        private LoggerInterface $logger = new NullLogger(),
        private ChallengePreprovisionerInterface $preprovisioner = new NullChallengePreprovisioner(),
        private ?string $origin = null,
    ) {
    }

    public function __invoke(Request $request): Response
    {
        $token = $this->tokenStorage->getToken();
        if ($token === null || $token instanceof RememberMeToken) {
            $this->logger->warning('DBSC registration refused: no interactive authentication.');

            return new JsonResponse([
                'error' => 'authentication_required',
            ], Response::HTTP_UNAUTHORIZED);
        }

        $origin = $this->origin ?? $request->getSchemeAndHttpHost();

        try {
            $issued = $this->handler->register(
                (string) $request->headers->get(SecureSessionHeaders::RESPONSE, ''),
                $token->getUserIdentifier(),
                $origin,
                $origin . $request->getPathInfo(),
            );
        } catch (DbscException $e) {
            $this->logger->warning('DBSC registration rejected.', [
                'exception' => $e,
            ]);

            return new JsonResponse([
                'error' => 'registration_failed',
            ], Response::HTTP_BAD_REQUEST);
        }

        if ($request->hasPreviousSession()) {
            $request->getSession()
                ->set(SessionBinding::sessionAttribute($this->cookieFactory->name()), $issued->sessionIdentifier);
        }

        $response = new JsonResponse($issued->config);
        $response->headers->setCookie(
            $this->cookieFactory->create($issued->cookieValue, $this->clock->now()->getTimestamp()),
        );
        $this->preprovisioner->preprovision($response, $issued->sessionIdentifier);

        return $response;
    }
}
