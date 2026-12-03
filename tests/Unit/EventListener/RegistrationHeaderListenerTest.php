<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Tests\Unit\EventListener;

use DateTimeImmutable;
use InvalidArgumentException;
use Jose\Component\Signature\Algorithm\ES256;
use Jose\Component\Signature\Algorithm\None;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\DbscBundle\Challenge\ChallengeManager;
use SpomkyLabs\DbscBundle\Challenge\InMemoryChallengeStore;
use SpomkyLabs\DbscBundle\EventListener\RegistrationHeaderListener;
use SpomkyLabs\DbscBundle\Http\SecureSessionHeaders;
use SpomkyLabs\DbscBundle\Jwt\AlgorithmProvider;
use SpomkyLabs\DbscBundle\Protocol\SessionProvider;
use SpomkyLabs\DbscBundle\Security\DeviceBoundSessionBadge;
use SpomkyLabs\DbscBundle\Tests\FixedClock;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Security\Core\User\InMemoryUser;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\Passport;
use Symfony\Component\Security\Http\Authenticator\Passport\SelfValidatingPassport;
use Symfony\Component\Security\Http\Event\LoginSuccessEvent;

/**
 * @internal
 */
final class RegistrationHeaderListenerTest extends TestCase
{
    #[Test]
    public function itEmitsTheRegistrationHeaderWhenTheBadgeIsEnabled(): void
    {
        // Given a login passport whose device-bound badge is enabled
        $response = new Response();
        $passport = new SelfValidatingPassport(new UserBadge('alice'));
        $passport->addBadge((new DeviceBoundSessionBadge())->enable());

        // When
        $this->listener()
            ->onLoginSuccess($this->event($passport, $response));

        // Then the browser is asked to register a device-bound key
        static::assertTrue($response->headers->has(SecureSessionHeaders::REGISTRATION));
        static::assertStringContainsString(
            'challenge=',
            (string) $response->headers->get(SecureSessionHeaders::REGISTRATION)
        );
    }

    #[Test]
    public function itEmitsTheAuthorizationParameterWhenTheBadgeCarriesOne(): void
    {
        // Given an enabled badge carrying an application-defined authorization value
        $response = new Response();
        $passport = new SelfValidatingPassport(new UserBadge('alice'));
        $passport->addBadge((new DeviceBoundSessionBadge())->enable()->setAuthorization('auth-token-123'));

        // When
        $this->listener()
            ->onLoginSuccess($this->event($passport, $response));

        // Then the registration header echoes it back as an authorization parameter
        static::assertStringContainsString(
            'authorization="auth-token-123"',
            (string) $response->headers->get(SecureSessionHeaders::REGISTRATION)
        );
    }

    #[Test]
    public function itOmitsTheAuthorizationParameterWhenTheBadgeHasNone(): void
    {
        // Given an enabled badge without an authorization value
        $response = new Response();
        $passport = new SelfValidatingPassport(new UserBadge('alice'));
        $passport->addBadge((new DeviceBoundSessionBadge())->enable());

        // When
        $this->listener()
            ->onLoginSuccess($this->event($passport, $response));

        // Then no authorization parameter is added
        static::assertStringNotContainsString(
            'authorization=',
            (string) $response->headers->get(SecureSessionHeaders::REGISTRATION)
        );
    }

    #[Test]
    public function itAdvertisesNoneOnlyWhenTheFirewallListsIt(): void
    {
        // Given two firewalls, one accepting unbound sessions
        $passport = new SelfValidatingPassport(new UserBadge('alice'));
        $passport->addBadge((new DeviceBoundSessionBadge())->enable());
        $default = new Response();
        $unbound = new Response();

        // When
        $this->listener()
            ->onLoginSuccess($this->event($passport, $default));
        $this->listener(algorithms: ['ES256', 'none'])
            ->onLoginSuccess($this->event($passport, $unbound));

        // Then only the opted-in firewall offers "none" to the browser
        static::assertStringStartsWith('(ES256);', (string) $default->headers->get(SecureSessionHeaders::REGISTRATION));
        static::assertStringStartsWith('(ES256 none);', (string) $unbound->headers->get(SecureSessionHeaders::REGISTRATION));
    }

    #[Test]
    public function itEmitsTheProviderParametersAndBindsTheKeyToTheChallenge(): void
    {
        // Given an enabled badge naming a session provider to share a key with
        $response = new Response();
        $passport = new SelfValidatingPassport(new UserBadge('alice'));
        $passport->addBadge((new DeviceBoundSessionBadge())->enable()->setProvider(
            new SessionProvider('https://idp.example', 'idp-session-1', 'thumb-abc'),
        ));
        $clock = new FixedClock(new DateTimeImmutable('2026-01-01T00:00:00+00:00'));
        $store = new InMemoryChallengeStore($clock);

        // When
        $this->listener(store: $store, clock: $clock)
            ->onLoginSuccess($this->event($passport, $response));

        // Then the header carries the three provider parameters and the challenge expects that key
        $header = (string) $response->headers->get(SecureSessionHeaders::REGISTRATION);
        static::assertStringContainsString(
            ';provider_key="thumb-abc";provider_session_id="idp-session-1";provider_url="https://idp.example"',
            $header,
        );
        preg_match('/challenge="([^"]+)"/', $header, $matches);
        static::assertSame('thumb-abc', $store->consume($matches[1])?->providerKey);
    }

    #[Test]
    public function itOmitsTheProviderParametersWithoutAProvider(): void
    {
        // Given an enabled badge without a provider
        $response = new Response();
        $passport = new SelfValidatingPassport(new UserBadge('alice'));
        $passport->addBadge((new DeviceBoundSessionBadge())->enable());

        // When
        $this->listener()
            ->onLoginSuccess($this->event($passport, $response));

        // Then
        static::assertStringNotContainsString('provider_', (string) $response->headers->get(SecureSessionHeaders::REGISTRATION));
    }

    #[Test]
    public function itDoesNotEmitWhenTheBadgeIsPresentButDisabled(): void
    {
        // Given a login passport whose badge was not enabled by the conditions
        $response = new Response();
        $passport = new SelfValidatingPassport(new UserBadge('alice'));
        $passport->addBadge(new DeviceBoundSessionBadge());

        // When
        $this->listener()
            ->onLoginSuccess($this->event($passport, $response));

        // Then no registration header is emitted
        static::assertFalse($response->headers->has(SecureSessionHeaders::REGISTRATION));
    }

    #[Test]
    public function itDoesNotEmitWithoutTheBadge(): void
    {
        // Given a login passport that did not opt in
        $response = new Response();
        $passport = new SelfValidatingPassport(new UserBadge('alice'));

        // When
        $this->listener()
            ->onLoginSuccess($this->event($passport, $response));

        // Then no registration header is emitted
        static::assertFalse($response->headers->has(SecureSessionHeaders::REGISTRATION));
    }

    #[Test]
    public function itEscapesParametersSoAValueCannotAlterTheHeader(): void
    {
        // Given a provider session id, received from outside, that tries to close its string and add a parameter
        $response = new Response();
        $passport = new SelfValidatingPassport(new UserBadge('alice'));
        $passport->addBadge(
            (new DeviceBoundSessionBadge())
                ->enable()
                ->setAuthorization('a\\b')
                ->setProvider(new SessionProvider('https://idp.example', 'sid";path="/evil', 'thumbprint')),
        );

        // When
        $this->listener()
            ->onLoginSuccess($this->event($passport, $response));

        // Then the quote and the backslash are escaped inside their own strings
        $header = (string) $response->headers->get(SecureSessionHeaders::REGISTRATION);
        static::assertStringContainsString(';provider_session_id="sid\\";path=\\"/evil";', $header);
        static::assertStringContainsString(';authorization="a\\\\b";', $header);
        static::assertSame(1, substr_count($header, ';path="'));
    }

    #[Test]
    public function itRefusesAParameterThatAStructuredFieldStringCannotCarry(): void
    {
        // Given an authorization value containing a line break
        $passport = new SelfValidatingPassport(new UserBadge('alice'));
        $passport->addBadge((new DeviceBoundSessionBadge())->enable()->setAuthorization("a\r\nX-Injected: 1"));

        // Then
        $this->expectException(InvalidArgumentException::class);

        // When
        $this->listener()
            ->onLoginSuccess($this->event($passport, new Response()));
    }

    private function listener(?InMemoryChallengeStore $store = null, ?FixedClock $clock = null, array $algorithms = ['ES256']): RegistrationHeaderListener
    {
        $clock ??= new FixedClock(new DateTimeImmutable('2026-01-01T00:00:00+00:00'));
        $challengeManager = new ChallengeManager($store ?? new InMemoryChallengeStore($clock), $clock, 300);
        $algorithmProvider = new AlgorithmProvider([new ES256(), new None()], $algorithms);

        return new RegistrationHeaderListener($challengeManager, $algorithmProvider, '/dbsc/register');
    }

    private function event(Passport $passport, Response $response): LoginSuccessEvent
    {
        $event = static::createStub(LoginSuccessEvent::class);
        $event->method('getPassport')
            ->willReturn($passport);
        $event->method('getResponse')
            ->willReturn($response);
        $event->method('getUser')
            ->willReturn(new InMemoryUser('alice', null));

        return $event;
    }
}
