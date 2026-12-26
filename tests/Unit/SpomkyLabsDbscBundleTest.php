<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Tests\Unit;

use InvalidArgumentException;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\DbscBundle\Controller\WellKnownController;
use SpomkyLabs\DbscBundle\Routing\DbscRouteLoader;
use SpomkyLabs\DbscBundle\SpomkyLabsDbscBundle;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\ParameterBag\ParameterBag;

/**
 * The `dbsc.federation` configuration and the `/.well-known/device-bound-sessions` document the
 * extension builds from it. The extension is loaded on a bare container, so no compiled container
 * left by an earlier run can answer in its place.
 *
 * @internal
 */
final class SpomkyLabsDbscBundleTest extends TestCase
{
    #[Test]
    public function itRefusesTheRelyingOriginsOption(): void
    {
        // Given a configuration listing origins allowed to share this site's device keys
        $federation = [
            'relying_origins' => ['https://rp.example'],
        ];

        // Then the option does not exist
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessage('Unrecognized option "relying_origins" under "dbsc.federation"');

        // When
        $this->load($federation);
    }

    #[Test]
    public function itBuildsTheRegisteringOriginsDocumentWithoutRelyingOrigins(): void
    {
        // Given a site that lets other origins register site-scoped sessions
        $federation = [
            'registering_origins' => ['https://reg.example', 'https://reg.example:8443'],
        ];

        // When
        $container = $this->load($federation);

        // Then the document lists those origins and nothing else
        static::assertSame([
            'registering_origins' => ['https://reg.example', 'https://reg.example:8443'],
        ], $container->getParameter('dbsc.well_known_document'));
    }

    #[Test]
    public function itServesTheRegisteringOriginsAsConfigured(): void
    {
        // Given a site that lets other origins register site-scoped sessions
        $federation = [
            'registering_origins' => ['https://reg.example', 'https://reg.example:8443'],
        ];

        // When
        $container = $this->load($federation);

        // Then the document carries the configured origins, in order, and the controller serves it
        $document = $container->getParameter('dbsc.well_known_document');
        static::assertIsArray($document);
        static::assertSame(['https://reg.example', 'https://reg.example:8443'], $document['registering_origins'] ?? null);
        static::assertSame([$document], $container->getDefinition(WellKnownController::class)->getArguments());
    }

    #[Test]
    public function itBuildsTheRelyingPartyDocument(): void
    {
        // Given a site that reuses the device keys of a session provider
        $federation = [
            'provider_origin' => 'https://idp.example',
        ];

        // When
        $container = $this->load($federation);

        // Then the document names the provider and the controller serves it
        $document = [
            'provider_origin' => 'https://idp.example',
        ];
        static::assertSame($document, $container->getParameter('dbsc.well_known_document'));
        static::assertSame([$document], $container->getDefinition(WellKnownController::class)->getArguments());
    }

    #[Test]
    public function itRefusesAProviderOriginBesideRegisteringOrigins(): void
    {
        // Given a configuration naming a session provider and listing registering origins
        $federation = [
            'provider_origin' => 'https://idp.example',
            'registering_origins' => ['https://reg.example'],
        ];

        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageMatches('/provider_origin.*registering_origins/');

        // When
        $this->load($federation);
    }

    #[Test]
    public function itBuildsNoDocumentWithoutFederation(): void
    {
        // When the federation configuration is left out
        $container = $this->load([]);

        // Then there is no document and no controller to serve one
        static::assertNull($container->getParameter('dbsc.well_known_document'));
        static::assertFalse($container->hasDefinition(WellKnownController::class));
    }

    #[Test]
    public function itRoutesTheWellKnownDocumentOnlyWhenThereIsOne(): void
    {
        // When the extension is loaded with a document and without one
        $withDocument = $this->load([
            'registering_origins' => ['https://reg.example'],
        ]);
        $withoutDocument = $this->load([]);

        // Then the route loader adds the well-known route in the first case only
        static::assertTrue($withDocument->getDefinition(DbscRouteLoader::class)->getArgument(1));
        static::assertFalse($withoutDocument->getDefinition(DbscRouteLoader::class)->getArgument(1));
    }

    /**
     * Loads the bundle extension with the given `dbsc.federation` configuration on a bare
     * container.
     *
     * @param array<string, mixed> $federation
     */
    private function load(array $federation): ContainerBuilder
    {
        $container = new ContainerBuilder(new ParameterBag([
            'kernel.environment' => 'test',
            'kernel.debug' => false,
            'kernel.build_dir' => sys_get_temp_dir(),
        ]));
        $extension = (new SpomkyLabsDbscBundle())->getContainerExtension();
        static::assertNotNull($extension);
        $extension->load([[
            'federation' => $federation,
        ]], $container);

        return $container;
    }
}
