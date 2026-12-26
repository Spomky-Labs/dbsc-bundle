<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Tests\Unit\Protocol;

use InvalidArgumentException;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\DbscBundle\Protocol\WellKnownDocumentFactory;

/**
 * @internal
 */
final class WellKnownDocumentFactoryTest extends TestCase
{
    #[Test]
    public function itBuildsARelyingPartyDocument(): void
    {
        // When a site names its session provider
        $document = WellKnownDocumentFactory::create('https://idp.example', []);

        // Then only provider_origin is served
        static::assertSame([
            'provider_origin' => 'https://idp.example',
        ], $document);
    }

    #[Test]
    public function itBuildsARegisteringOriginsDocument(): void
    {
        // When a site lists registering origins
        $document = WellKnownDocumentFactory::create(null, ['https://reg.example']);

        // Then only registering_origins is served
        static::assertSame([
            'registering_origins' => ['https://reg.example'],
        ], $document);
    }

    #[Test]
    public function itBuildsNothingWhenFederationIsNotConfigured(): void
    {
        // Then
        static::assertNull(WellKnownDocumentFactory::create(null, []));
    }

    #[Test]
    public function itRefusesAProviderOriginBesideRegisteringOrigins(): void
    {
        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage(
            'dbsc.federation: a site that names its session provider (provider_origin) cannot also list registering_origins.'
        );

        // When
        WellKnownDocumentFactory::create('https://idp.example', ['https://reg.example']);
    }
}
