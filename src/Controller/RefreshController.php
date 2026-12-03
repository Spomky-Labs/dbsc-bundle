<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Controller;

use Psr\Clock\ClockInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;
use SpomkyLabs\DbscBundle\Exception\DbscException;
use SpomkyLabs\DbscBundle\Exception\SessionExpiredException;
use SpomkyLabs\DbscBundle\Exception\TooManyChallengesException;
use SpomkyLabs\DbscBundle\Exception\UnknownSessionException;
use SpomkyLabs\DbscBundle\Http\BoundCookieFactoryInterface;
use SpomkyLabs\DbscBundle\Http\SecureSessionHeaders;
use SpomkyLabs\DbscBundle\Protocol\ChallengePreprovisionerInterface;
use SpomkyLabs\DbscBundle\Protocol\NullChallengePreprovisioner;
use SpomkyLabs\DbscBundle\Protocol\RefreshHandlerInterface;
use SpomkyLabs\DbscBundle\Protocol\SessionConfigFactoryInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * DBSC refresh endpoint. A request without a proof is answered with a challenge (403 +
 * `Secure-Session-Challenge` carrying the session id); the browser retries with a signed proof
 * in `Secure-Session-Response`, which is verified before a new bound cookie is issued. A dead or
 * expired session is answered with a terminating 4xx so the browser stops the session.
 *
 * A successful refresh is handed to the {@see ChallengePreprovisionerInterface}, which may attach
 * the next challenge to the response so the browser skips the unsigned first request next time.
 *
 * The proof is read from the `Secure-Session-Response` header only, as the specification defines
 * no request body. A challenge is only issued by the handler for a session that has a live
 * binding: an unknown session identifier is terminated straight away, so the endpoint cannot be
 * used to fill the challenge store. When the firewall configures a challenge limiter, a session
 * that asks for challenges too fast is answered with a `429` and a `Retry-After` header.
 *
 * The origin the proof audience is checked against, and the one announced in the session
 * configuration, is the configured `origin` of the firewall. Without it, it is taken from the
 * request host, which is only safe when the application restricts the hosts it answers to.
 */
final readonly class RefreshController
{
    public function __construct(
        private RefreshHandlerInterface $handler,
        private BoundCookieFactoryInterface $cookieFactory,
        private ClockInterface $clock,
        private SessionConfigFactoryInterface $configFactory,
        private LoggerInterface $logger = new NullLogger(),
        private ChallengePreprovisionerInterface $preprovisioner = new NullChallengePreprovisioner(),
        private ?string $origin = null,
    ) {
    }

    public function __invoke(Request $request): Response
    {
        $sessionIdentifier = (string) $request->headers->get(SecureSessionHeaders::SESSION_ID, '');
        if ($sessionIdentifier === '') {
            return new JsonResponse([
                'error' => 'missing_session_id',
            ], Response::HTTP_BAD_REQUEST);
        }

        $proof = (string) $request->headers->get(SecureSessionHeaders::RESPONSE, '');
        if ($proof === '') {
            return $this->challenge($sessionIdentifier);
        }

        $origin = $this->origin ?? $request->getSchemeAndHttpHost();

        try {
            $issued = $this->handler->refresh(
                $sessionIdentifier,
                $proof,
                $origin,
                $origin . $request->getPathInfo(),
            );
        } catch (SessionExpiredException $e) {
            return $this->expired($e);
        } catch (UnknownSessionException $e) {
            return $this->unknown($e);
        } catch (DbscException $e) {
            $this->logger->warning('DBSC refresh rejected.', [
                'exception' => $e,
            ]);

            return $this->challenge($sessionIdentifier);
        }

        $response = new JsonResponse($issued->config);
        $response->headers->setCookie(
            $this->cookieFactory->create($issued->cookieValue, $this->clock->now()->getTimestamp()),
        );
        $this->preprovisioner->preprovision($response, $issued->sessionIdentifier);

        return $response;
    }

    /**
     * Gracefully ends a session whose durable lifetime has elapsed: a `200` carrying a
     * `continue: false` document and a cleared bound cookie, so the browser stops refreshing
     * without treating it as an error.
     */
    private function expired(SessionExpiredException $exception): Response
    {
        $this->logger->info('DBSC session expired on refresh.', [
            'exception' => $exception,
        ]);

        $response = new JsonResponse($this->configFactory->terminate());
        $response->headers->setCookie($this->cookieFactory->clear());

        return $response;
    }

    /**
     * Ends a session the server no longer knows with a terminating `401`.
     */
    private function unknown(UnknownSessionException $exception): Response
    {
        $this->logger->info('DBSC session terminated on refresh.', [
            'exception' => $exception,
        ]);

        return new JsonResponse([
            'error' => 'session_terminated',
        ], Response::HTTP_UNAUTHORIZED);
    }

    /**
     * Asks the device to sign a fresh challenge (`403`), or ends the session when it has no live
     * binding to issue a challenge for. A session over its challenge limit gets a `429`.
     */
    private function challenge(string $sessionIdentifier): Response
    {
        try {
            $challenge = $this->handler->challenge($sessionIdentifier);
        } catch (SessionExpiredException $e) {
            return $this->expired($e);
        } catch (UnknownSessionException $e) {
            return $this->unknown($e);
        } catch (TooManyChallengesException $e) {
            $this->logger->warning('DBSC challenge refused: too many requests for the session.', [
                'exception' => $e,
            ]);

            return new JsonResponse([
                'error' => 'too_many_requests',
            ], Response::HTTP_TOO_MANY_REQUESTS, [
                'Retry-After' => (string) max(1, $e->retryAfter - $this->clock->now()->getTimestamp()),
            ]);
        }

        $response = new JsonResponse(null, Response::HTTP_FORBIDDEN);
        $response->headers->set(
            SecureSessionHeaders::CHALLENGE,
            SecureSessionHeaders::challengeValue($challenge->value, $sessionIdentifier),
        );

        return $response;
    }
}
