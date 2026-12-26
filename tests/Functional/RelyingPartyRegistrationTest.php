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
use SpomkyLabs\DbscBundle\Challenge\ChallengeManagerInterface;
use SpomkyLabs\DbscBundle\Http\SecureSessionHeaders;
use SpomkyLabs\DbscBundle\Jwt\JwkThumbprint;
use SpomkyLabs\DbscBundle\Session\SessionBindingRepository;
use SpomkyLabs\DbscBundle\Tests\AppKernel;
use function sprintf;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\KernelInterface;
use Symfony\Component\Security\Core\User\InMemoryUser;

/**
 * The relying party side of federated sessions: a site that names its session provider asks the
 * browser to reuse the provider's device key, and accepts only a registration made with that key.
 *
 * @internal
 */
final class RelyingPartyRegistrationTest extends WebTestCase
{
    #[Test]
    public function itAnnouncesTheProviderInTheRegistrationHeader(): void
    {
        // Given a relying party and the key of the user's session on the provider
        $client = $this->client();
        $thumbprint = JwkThumbprint::sha256(JWKFactory::createECKey('P-256')->toPublic()->all());

        // When the user logs in with the session the provider handed over
        $client->request('POST', '/test-login', [
            '_device_bound_session' => '1',
            '_provider_session_id' => 'idp-session-1',
            '_provider_key' => $thumbprint,
        ]);

        // Then the header asks the browser to reuse the provider's key, and the challenge expects that key
        $header = (string) $client->getResponse()->headers->get(SecureSessionHeaders::REGISTRATION);
        static::assertStringContainsString(
            sprintf(
                ';provider_key="%s";provider_session_id="idp-session-1";provider_url="https://idp.example"',
                $thumbprint
            ),
            $header,
        );
        preg_match('/challenge="([^"]+)"/', $header, $matches);
        static::assertSame(
            $thumbprint,
            $this->challenges('login')
                ->consumeForRegistration($matches[1] ?? '', 'alice')
                ->providerKey
        );
    }

    #[Test]
    public function itRegistersASessionSharingTheProviderKey(): void
    {
        // Given an interactive session for "alice" and a challenge bound to the provider's key
        $client = $this->client();
        $client->loginUser(new InMemoryUser('alice', 'test', ['ROLE_USER']), 'stateful');
        $providerKey = JWKFactory::createECKey('P-256');
        $thumbprint = JwkThumbprint::sha256($providerKey->toPublic()->all());
        $challenge = $this->challenges('stateful')
            ->issueForRegistration('alice', null, $thumbprint);

        // When the browser registers with the provider's key
        $this->register($client, $providerKey, $challenge->value);

        // Then the binding records that key
        $response = $client->getResponse();
        static::assertSame(Response::HTTP_OK, $response->getStatusCode());
        /** @var array{session_identifier: string} $config */
        $config = json_decode((string) $response->getContent(), true, 512, JSON_THROW_ON_ERROR);
        $binding = $this->repository()
            ->findBySessionIdentifier($config['session_identifier']);
        static::assertNotNull($binding);
        static::assertSame($thumbprint, JwkThumbprint::sha256($binding->publicKeyJwk));
    }

    #[Test]
    public function itRefusesARegistrationMadeWithAnotherKey(): void
    {
        // Given an interactive session for "alice" and a challenge bound to the provider's key
        $client = $this->client();
        $client->loginUser(new InMemoryUser('alice', 'test', ['ROLE_USER']), 'stateful');
        $thumbprint = JwkThumbprint::sha256(JWKFactory::createECKey('P-256')->toPublic()->all());
        $challenge = $this->challenges('stateful')
            ->issueForRegistration('alice', null, $thumbprint);

        // When the browser registers with a key of its own
        $this->register($client, JWKFactory::createECKey('P-256'), $challenge->value);

        // Then the registration is refused
        static::assertSame(Response::HTTP_BAD_REQUEST, $client->getResponse()->getStatusCode());
        static::assertNull($client->getCookieJar()->get('dbsc_session'));
    }

    /**
     * Builds the test kernel as a relying party of https://idp.example.
     *
     * @param array<string, mixed> $options
     */
    protected static function createKernel(array $options = []): KernelInterface
    {
        return AppKernel::withFederation('test', [
            'provider_origin' => 'https://idp.example',
        ]);
    }

    private function client(): KernelBrowser
    {
        $client = self::createClient();
        $client->disableReboot();

        return $client;
    }

    private function register(KernelBrowser $client, JWK $key, string $challenge): void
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
        $client->request('POST', '/stateful/dbsc/register', [], [], [
            'HTTP_SECURE_SESSION_RESPONSE' => (new CompactSerializer())->serialize($jws, 0),
        ]);
    }

    private function repository(): SessionBindingRepository
    {
        /** @var SessionBindingRepository $repository */
        $repository = static::getContainer()->get('dbsc.binding_repository.stateful');

        return $repository;
    }

    private function challenges(string $firewall): ChallengeManagerInterface
    {
        /** @var ChallengeManagerInterface $manager */
        $manager = static::getContainer()->get('dbsc.challenge_manager.' . $firewall);

        return $manager;
    }
}
