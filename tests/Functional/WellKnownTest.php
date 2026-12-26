<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Tests\Functional;

use const JSON_THROW_ON_ERROR;
use PHPUnit\Framework\Attributes\Test;
use SpomkyLabs\DbscBundle\Tests\AppKernel;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\KernelInterface;

/**
 * @internal
 */
final class WellKnownTest extends WebTestCase
{
    #[Test]
    public function itServesTheProviderOriginOfARelyingParty(): void
    {
        // Given a site that reuses the device keys of https://idp.example
        $client = self::createClient([
            'federation' => [
                'provider_origin' => 'https://idp.example',
            ],
        ]);

        // When a browser fetches the well-known document
        $client->request('GET', '/.well-known/device-bound-sessions');

        // Then it gets the JSON the spec expects from a relying party
        $response = $client->getResponse();
        static::assertSame(Response::HTTP_OK, $response->getStatusCode());
        static::assertSame('application/json', $response->headers->get('Content-Type'));
        static::assertSame('{"provider_origin":"https://idp.example"}', (string) $response->getContent());
    }

    #[Test]
    public function itServesTheRegisteringOrigins(): void
    {
        // Given a site that lets https://reg.example register site-scoped sessions
        $client = self::createClient([
            'federation' => [
                'registering_origins' => ['https://reg.example'],
            ],
        ]);

        // When a browser fetches the well-known document
        $client->request('GET', '/.well-known/device-bound-sessions');

        // Then the document lists that origin
        $response = $client->getResponse();
        static::assertSame(Response::HTTP_OK, $response->getStatusCode());
        static::assertSame('application/json', $response->headers->get('Content-Type'));
        $document = json_decode((string) $response->getContent(), true, 512, JSON_THROW_ON_ERROR);
        static::assertIsArray($document);
        static::assertSame(['https://reg.example'], $document['registering_origins'] ?? null);
    }

    #[Test]
    public function itNeverServesRelyingOrigins(): void
    {
        // Given a site that lets https://reg.example register site-scoped sessions
        $client = self::createClient([
            'federation' => [
                'registering_origins' => ['https://reg.example'],
            ],
        ]);

        // When a browser fetches the well-known document
        $client->request('GET', '/.well-known/device-bound-sessions');

        // Then the document carries no relying_origins: no other site may share this site's device keys
        static::assertSame('{"registering_origins":["https://reg.example"]}', (string) $client->getResponse()->getContent());
    }

    #[Test]
    public function itServesNoDocumentWithoutFederation(): void
    {
        // Given a site without federation configuration
        $client = self::createClient();

        // When a browser fetches the well-known document
        $client->request('GET', '/.well-known/device-bound-sessions');

        // Then there is none
        static::assertSame(Response::HTTP_NOT_FOUND, $client->getResponse()->getStatusCode());
    }

    /**
     * Builds the test kernel with the `dbsc.federation` configuration passed as the `federation`
     * option of {@see createClient()}.
     *
     * @param array<string, mixed> $options
     */
    protected static function createKernel(array $options = []): KernelInterface
    {
        /** @var array<string, mixed> $federation */
        $federation = $options['federation'] ?? [];

        return AppKernel::withFederation('test', $federation);
    }
}
