<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Tests\Functional;

use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\JWK;
use Jose\Component\KeyManagement\JWKFactory;
use Jose\Component\Signature\Algorithm\ES256;
use Jose\Component\Signature\JWSBuilder;
use Jose\Component\Signature\Serializer\CompactSerializer;
use const JSON_THROW_ON_ERROR;
use PHPUnit\Framework\Attributes\Test;
use SpomkyLabs\DbscBundle\Challenge\Challenge;
use SpomkyLabs\DbscBundle\Challenge\ChallengeManagerInterface;
use SpomkyLabs\DbscBundle\Http\SecureSessionHeaders;
use SpomkyLabs\DbscBundle\Session\BoundCookieToken;
use SpomkyLabs\DbscBundle\Session\SessionBinding;
use SpomkyLabs\DbscBundle\Session\SessionBindingRepository;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\BrowserKit\Cookie;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Security\Core\User\InMemoryUser;

/**
 * Exercises a stateful (session-backed), lazy firewall: who may register a device key, and how
 * far a session opened from the device-bound cookie is trusted.
 *
 * @internal
 */
final class StatefulFirewallTest extends WebTestCase
{
    private const COOKIE = 'dbsc_session';

    private const REGISTER = '/stateful/dbsc/register';

    #[Test]
    public function itRegistersADeviceForTheUserWhoJustLoggedIn(): void
    {
        // Given an interactive session for "alice" and the challenge issued at her login
        $client = $this->client();
        $client->loginUser(new InMemoryUser('alice', 'test', ['ROLE_USER']), 'stateful');
        $challenge = $this->challenges()
            ->issue(Challenge::registrationSubject('alice'));

        // When the browser registers its device key
        $this->register($client, $challenge->value);

        // Then a binding is recorded for her and the first bound cookie is issued
        $response = $client->getResponse();
        static::assertSame(Response::HTTP_OK, $response->getStatusCode());
        /** @var array{session_identifier: string} $config */
        $config = json_decode((string) $response->getContent(), true, 512, JSON_THROW_ON_ERROR);
        static::assertSame(
            'alice',
            $this->repository()
                ->findBySessionIdentifier($config['session_identifier'])?->userIdentifier
        );
        static::assertNotNull($client->getCookieJar()->get(self::COOKIE));
    }

    #[Test]
    public function itRefusesToRegisterWithoutAnAuthenticatedSession(): void
    {
        // Given a valid login challenge but no authenticated session
        $client = $this->client();
        $challenge = $this->challenges()
            ->issue(Challenge::registrationSubject('alice'));

        // When
        $this->register($client, $challenge->value);

        // Then
        static::assertSame(Response::HTTP_UNAUTHORIZED, $client->getResponse()->getStatusCode());
    }

    #[Test]
    public function itRefusesToBindAStolenSessionWithAChallengeFromAnotherLogin(): void
    {
        // Given the session of "alice" (e.g. a stolen session cookie) and a challenge the attacker got by logging in as "mallory"
        $client = $this->client();
        $client->loginUser(new InMemoryUser('alice', 'test', ['ROLE_USER']), 'stateful');
        $challenge = $this->challenges()
            ->issue(Challenge::registrationSubject('mallory'));

        // When the attacker registers their own key
        $this->register($client, $challenge->value);

        // Then the registration is rejected
        static::assertSame(Response::HTTP_BAD_REQUEST, $client->getResponse()->getStatusCode());
    }

    #[Test]
    public function itRefusesToBindASessionWithARefreshChallenge(): void
    {
        // Given the session of "alice" and a challenge obtained from the refresh endpoint of an existing session
        $client = $this->client();
        $this->seedBinding('tok-1', time());
        $client->request('POST', '/stateful/dbsc/refresh', [], [], [
            'HTTP_SEC_SECURE_SESSION_ID' => 'sid-tok-1',
        ]);
        preg_match(
            '/^"([^"]+)"/',
            (string) $client->getResponse()
                ->headers->get(SecureSessionHeaders::CHALLENGE),
            $matches
        );
        static::assertNotSame('', $matches[1] ?? '');
        $client->loginUser(new InMemoryUser('alice', 'test', ['ROLE_USER']), 'stateful');

        // When
        $this->register($client, $matches[1] ?? '');

        // Then
        static::assertSame(Response::HTTP_BAD_REQUEST, $client->getResponse()->getStatusCode());
    }

    #[Test]
    public function itRefusesToRegisterASecondKeyFromADeviceBoundCookie(): void
    {
        // Given a request authenticated only by a (possibly copied) device-bound cookie, and a valid challenge for that user
        $client = $this->client();
        $client->getCookieJar()
            ->set(new Cookie(self::COOKIE, $this->seedBinding('tok-1', time())));
        $challenge = $this->challenges()
            ->issue(Challenge::registrationSubject('alice'));

        // When
        $this->register($client, $challenge->value);

        // Then a remembered authentication cannot mint a new device-bound credential
        static::assertSame(Response::HTTP_UNAUTHORIZED, $client->getResponse()->getStatusCode());
    }

    #[Test]
    public function itStopsTrustingASessionOpenedFromTheBoundCookieOnceTheCookieIsGone(): void
    {
        // Given a session opened from the device-bound cookie
        $client = $this->client();
        $client->getCookieJar()
            ->set(new Cookie(self::COOKIE, $this->seedBinding('tok-1', time())));
        $client->request('GET', '/stateful');
        static::assertSame('hello alice', $client->getResponse()->getContent());

        // When the session cookie is replayed without the bound cookie (a copied session cookie)
        $client->getCookieJar()
            ->expire(self::COOKIE);
        $client->request('GET', '/stateful');

        // Then the session alone no longer authenticates
        static::assertSame(Response::HTTP_UNAUTHORIZED, $client->getResponse()->getStatusCode());
    }

    #[Test]
    public function itStopsTrustingASessionOpenedFromTheBoundCookieOnceTheTokenIsRotated(): void
    {
        // Given a session opened from the device-bound cookie
        $client = $this->client();
        $client->getCookieJar()
            ->set(new Cookie(self::COOKIE, $this->seedBinding('tok-1', time())));
        $client->request('GET', '/stateful');
        static::assertSame('hello alice', $client->getResponse()->getContent());

        // When the legitimate browser has refreshed, rotating the token away from the copied one
        $binding = $this->repository()
            ->findBySessionIdentifier('sid-tok-1');
        static::assertInstanceOf(SessionBinding::class, $binding);
        $this->repository()
            ->save($binding->withCookieToken(BoundCookieToken::create('tok-2', time())));
        $client->request('GET', '/stateful');

        // Then the copied session and cookie pair is refused
        static::assertSame(Response::HTTP_UNAUTHORIZED, $client->getResponse()->getStatusCode());
    }

    #[Test]
    public function itKeepsServingASessionBackedByAValidBoundCookie(): void
    {
        // Given a session opened from the device-bound cookie
        $client = $this->client();
        $client->getCookieJar()
            ->set(new Cookie(self::COOKIE, $this->seedBinding('tok-1', time())));
        $client->request('GET', '/stateful');

        // When the next request carries both the session and the still-valid bound cookie
        $client->request('GET', '/stateful');

        // Then
        static::assertSame('hello alice', $client->getResponse()->getContent());
    }

    #[Test]
    public function itLeavesAnInteractiveSessionAloneWhenNoBoundCookieIsSent(): void
    {
        // Given a session opened by an interactive login, with no device-bound cookie
        $client = $this->client();
        $client->loginUser(new InMemoryUser('alice', 'test', ['ROLE_USER']), 'stateful');

        // When
        $client->request('GET', '/stateful');

        // Then the session authenticates as before
        static::assertSame('hello alice', $client->getResponse()->getContent());
    }

    private function client(): KernelBrowser
    {
        $client = self::createClient();
        $client->disableReboot();

        return $client;
    }

    private function register(KernelBrowser $client, string $challenge): void
    {
        $client->request('POST', self::REGISTER, [], [], [
            'HTTP_SECURE_SESSION_RESPONSE' => $this->proof(JWKFactory::createECKey('P-256'), $challenge),
        ]);
    }

    private function proof(JWK $key, string $challenge): string
    {
        $jws = (new JWSBuilder(new AlgorithmManager([new ES256()])))
            ->create()
            ->withPayload(json_encode([
                'jti' => $challenge,
            ], JSON_THROW_ON_ERROR))
            ->addSignature($key, [
                'alg' => 'ES256',
                'typ' => 'dbsc+jwt',
                'jwk' => $key->toPublic()
                    ->all(),
            ])
            ->build();

        return (new CompactSerializer())->serialize($jws, 0);
    }

    private function seedBinding(string $random, int $issuedAt): string
    {
        $cookieToken = BoundCookieToken::create($random, $issuedAt);
        $this->repository()
            ->save(new SessionBinding('sid-' . $random, [
                'kty' => 'EC',
            ], 'alice', $issuedAt, $cookieToken));

        return $cookieToken;
    }

    private function repository(): SessionBindingRepository
    {
        /** @var SessionBindingRepository $repository */
        $repository = static::getContainer()->get('dbsc.binding_repository.stateful');

        return $repository;
    }

    private function challenges(): ChallengeManagerInterface
    {
        /** @var ChallengeManagerInterface $manager */
        $manager = static::getContainer()->get('dbsc.challenge_manager.stateful');

        return $manager;
    }
}
