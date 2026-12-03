<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Tests\Unit\Controller;

use DateTimeImmutable;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\DbscBundle\Challenge\Challenge;
use SpomkyLabs\DbscBundle\Challenge\ChallengeManager;
use SpomkyLabs\DbscBundle\Challenge\InMemoryChallengeStore;
use SpomkyLabs\DbscBundle\Controller\RefreshController;
use SpomkyLabs\DbscBundle\Exception\SessionExpiredException;
use SpomkyLabs\DbscBundle\Exception\TooManyChallengesException;
use SpomkyLabs\DbscBundle\Exception\UnknownSessionException;
use SpomkyLabs\DbscBundle\Http\BoundCookieFactory;
use SpomkyLabs\DbscBundle\Http\SecureSessionHeaders;
use SpomkyLabs\DbscBundle\Protocol\ChallengePreprovisioner;
use SpomkyLabs\DbscBundle\Protocol\ChallengePreprovisionerInterface;
use SpomkyLabs\DbscBundle\Protocol\IssuedSession;
use SpomkyLabs\DbscBundle\Protocol\NullChallengePreprovisioner;
use SpomkyLabs\DbscBundle\Protocol\RefreshHandlerInterface;
use SpomkyLabs\DbscBundle\Protocol\SessionConfigFactory;
use SpomkyLabs\DbscBundle\Tests\FixedClock;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * @internal
 */
final class RefreshControllerTest extends TestCase
{
    #[Test]
    public function itGracefullyTerminatesAnExpiredSession(): void
    {
        // Given a handler that reports the session lifetime has elapsed
        $handler = static::createStub(RefreshHandlerInterface::class);
        $handler->method('refresh')
            ->willThrowException(SessionExpiredException::forIdentifier('session-1'));

        // When a proof is presented for it
        $response = $this->controller($handler)
            ->__invoke($this->proofRequest('session-1'));

        // Then the browser is told to stop with continue: false and the cookie is cleared
        static::assertSame(Response::HTTP_OK, $response->getStatusCode());
        static::assertSame('{"continue":false}', (string) $response->getContent());
        $cookies = $response->headers->getCookies();
        static::assertNotSame([], $cookies);
        static::assertSame('', $cookies[0]->getValue());
    }

    #[Test]
    public function itTerminatesAnUnknownSessionWithA401(): void
    {
        // Given a handler that does not know the session
        $handler = static::createStub(RefreshHandlerInterface::class);
        $handler->method('refresh')
            ->willThrowException(UnknownSessionException::forIdentifier('session-1'));

        // When
        $response = $this->controller($handler)
            ->__invoke($this->proofRequest('session-1'));

        // Then
        static::assertSame(Response::HTTP_UNAUTHORIZED, $response->getStatusCode());
    }

    #[Test]
    public function itChallengesAKnownSessionThatPresentsNoProof(): void
    {
        // Given a handler that issues a challenge for the session
        $handler = static::createStub(RefreshHandlerInterface::class);
        $handler->method('challenge')
            ->willReturn(new Challenge('challenge-1', 1_800_000_000, 'session-1'));
        $request = Request::create('/dbsc/refresh', 'POST');
        $request->headers->set(SecureSessionHeaders::SESSION_ID, 'session-1');

        // When no proof is presented
        $response = $this->controller($handler)
            ->__invoke($request);

        // Then the device is challenged
        static::assertSame(Response::HTTP_FORBIDDEN, $response->getStatusCode());
        static::assertSame(
            '"challenge-1";id="session-1"',
            (string) $response->headers->get(SecureSessionHeaders::CHALLENGE),
        );
    }

    #[Test]
    public function itDoesNotChallengeAnUnknownSession(): void
    {
        // Given a handler that knows no binding for the session
        $handler = static::createStub(RefreshHandlerInterface::class);
        $handler->method('challenge')
            ->willThrowException(UnknownSessionException::forIdentifier('session-1'));
        $request = Request::create('/dbsc/refresh', 'POST');
        $request->headers->set(SecureSessionHeaders::SESSION_ID, 'session-1');

        // When no proof is presented
        $response = $this->controller($handler)
            ->__invoke($request);

        // Then the session is terminated and no challenge is issued
        static::assertSame(Response::HTTP_UNAUTHORIZED, $response->getStatusCode());
        static::assertFalse($response->headers->has(SecureSessionHeaders::CHALLENGE));
    }

    #[Test]
    public function itGracefullyTerminatesAnExpiredSessionThatPresentsNoProof(): void
    {
        // Given a handler that reports the session lifetime has elapsed when asked for a challenge
        $handler = static::createStub(RefreshHandlerInterface::class);
        $handler->method('challenge')
            ->willThrowException(SessionExpiredException::forIdentifier('session-1'));
        $request = Request::create('/dbsc/refresh', 'POST');
        $request->headers->set(SecureSessionHeaders::SESSION_ID, 'session-1');

        // When no proof is presented
        $response = $this->controller($handler)
            ->__invoke($request);

        // Then
        static::assertSame(Response::HTTP_OK, $response->getStatusCode());
        static::assertSame('{"continue":false}', (string) $response->getContent());
    }

    #[Test]
    public function itIgnoresAProofSentInTheRequestBody(): void
    {
        // Given a request carrying a proof in its body instead of the Secure-Session-Response header
        $handler = static::createMock(RefreshHandlerInterface::class);
        $handler->expects(static::never())
            ->method('refresh');
        $handler->method('challenge')
            ->willReturn(new Challenge('challenge-1', 1_800_000_000, 'session-1'));
        $request = Request::create('/dbsc/refresh', 'POST', [], [], [], [], 'a-proof');
        $request->headers->set(SecureSessionHeaders::SESSION_ID, 'session-1');

        // When
        $response = $this->controller($handler)
            ->__invoke($request);

        // Then the body is not read as a proof: the device is challenged
        static::assertSame(Response::HTTP_FORBIDDEN, $response->getStatusCode());
    }

    #[Test]
    public function itPreprovisionsTheNextChallengeOnASuccessfulRefresh(): void
    {
        // Given a handler that grants the refresh and a firewall with pre-provisioning enabled
        $handler = static::createStub(RefreshHandlerInterface::class);
        $handler->method('refresh')
            ->willReturn(new IssuedSession('session-1', 'new-token', [
                'session_identifier' => 'session-1',
            ]));
        $clock = new FixedClock(new DateTimeImmutable('2026-01-01T00:00:00+00:00'));
        $manager = new ChallengeManager(new InMemoryChallengeStore($clock), $clock, 300);

        // When
        $response = $this->controller($handler, new ChallengePreprovisioner($manager, 600, 300))
            ->__invoke($this->proofRequest('session-1'));

        // Then the 200 carries the rotated cookie and the next challenge bound to the session
        static::assertSame(Response::HTTP_OK, $response->getStatusCode());
        static::assertSame('new-token', $response->headers->getCookies()[0]->getValue());
        static::assertStringEndsWith(';id="session-1"', (string) $response->headers->get(SecureSessionHeaders::CHALLENGE));
    }

    #[Test]
    public function itDoesNotPreprovisionByDefault(): void
    {
        // Given a handler that grants the refresh on a firewall without pre-provisioning
        $handler = static::createStub(RefreshHandlerInterface::class);
        $handler->method('refresh')
            ->willReturn(new IssuedSession('session-1', 'new-token', []));

        // When
        $response = $this->controller($handler)
            ->__invoke($this->proofRequest('session-1'));

        // Then
        static::assertSame(Response::HTTP_OK, $response->getStatusCode());
        static::assertFalse($response->headers->has(SecureSessionHeaders::CHALLENGE));
    }

    #[Test]
    public function itAnswersA429WhenTheSessionAsksForTooManyChallenges(): void
    {
        // Given a handler whose challenge limiter is exhausted for thirty more seconds
        $now = (new DateTimeImmutable('2026-01-01T00:00:00+00:00'))->getTimestamp();
        $handler = static::createStub(RefreshHandlerInterface::class);
        $handler->method('challenge')
            ->willThrowException(TooManyChallengesException::retryAfter($now + 30));
        $request = Request::create('/dbsc/refresh', 'POST');
        $request->headers->set(SecureSessionHeaders::SESSION_ID, 'session-1');

        // When
        $response = $this->controller($handler)
            ->__invoke($request);

        // Then no challenge is issued and the browser is told when to come back
        static::assertSame(Response::HTTP_TOO_MANY_REQUESTS, $response->getStatusCode());
        static::assertSame('30', $response->headers->get('Retry-After'));
        static::assertFalse($response->headers->has(SecureSessionHeaders::CHALLENGE));
    }

    #[Test]
    public function itChecksTheProofAgainstTheConfiguredOriginRatherThanTheRequestHost(): void
    {
        // Given a firewall with a configured origin and a request sent under another Host
        $handler = $this->createMock(RefreshHandlerInterface::class);
        $handler->expects(static::once())
            ->method('refresh')
            ->with('session-1', 'a-proof', 'https://app.example.com', 'https://app.example.com/dbsc/refresh')
            ->willReturn(new IssuedSession('session-1', 'new-token', []));
        $request = $this->proofRequest('session-1');
        $request->headers->set('Host', 'evil.example');

        // When
        $response = $this->controller($handler, origin: 'https://app.example.com')
            ->__invoke($request);

        // Then
        static::assertSame(Response::HTTP_OK, $response->getStatusCode());
    }

    private function controller(
        RefreshHandlerInterface $handler,
        ChallengePreprovisionerInterface $preprovisioner = new NullChallengePreprovisioner(),
        ?string $origin = null,
    ): RefreshController {
        $clock = new FixedClock(new DateTimeImmutable('2026-01-01T00:00:00+00:00'));
        $cookie = [
            'name' => 'dbsc_session',
            'path' => '/',
            'domain' => null,
            'secure' => true,
            'http_only' => true,
            'same_site' => 'lax',
            'lifetime' => 600,
        ];

        return new RefreshController(
            $handler,
            new BoundCookieFactory($cookie),
            $clock,
            new SessionConfigFactory('/dbsc/refresh', $cookie),
            preprovisioner: $preprovisioner,
            origin: $origin,
        );
    }

    private function proofRequest(string $sessionId): Request
    {
        $request = Request::create('/dbsc/refresh', 'POST');
        $request->headers->set(SecureSessionHeaders::SESSION_ID, $sessionId);
        $request->headers->set(SecureSessionHeaders::RESPONSE, 'a-proof');

        return $request;
    }
}
