<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Tests\Functional;

use PHPUnit\Framework\Attributes\Test;
use SpomkyLabs\DbscBundle\Protocol\RefreshHandlerInterface;
use SpomkyLabs\DbscBundle\Protocol\RegistrationHandlerInterface;
use SpomkyLabs\DbscBundle\Tests\AppKernel;
use Symfony\Bundle\FrameworkBundle\Routing\Router;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\HttpKernel\KernelInterface;

/**
 * @internal
 */
final class ContainerTest extends KernelTestCase
{
    #[Test]
    public function theContainerCompilesAndWiresThePerFirewallProtocolServices(): void
    {
        // Given a booted kernel with DBSC enabled on the "login" and "secured" firewalls
        self::bootKernel();
        $container = static::getContainer();

        // Then each firewall has its own handler graph
        static::assertInstanceOf(
            RegistrationHandlerInterface::class,
            $container->get('dbsc.registration_handler.login')
        );
        static::assertInstanceOf(RefreshHandlerInterface::class, $container->get('dbsc.refresh_handler.login'));
        static::assertInstanceOf(
            RegistrationHandlerInterface::class,
            $container->get('dbsc.registration_handler.secured')
        );
        static::assertInstanceOf(RefreshHandlerInterface::class, $container->get('dbsc.refresh_handler.secured'));
    }

    #[Test]
    public function itRegistersOneRoutePairPerFirewall(): void
    {
        // Given
        self::bootKernel();
        /** @var Router $router */
        $router = static::getContainer()->get('router');
        $routes = $router->getRouteCollection();

        // Then the routes are derived from the firewall names
        static::assertSame('/dbsc/login/register', $routes->get('dbsc_register_login')?->getPath());
        static::assertSame('/dbsc/login/refresh', $routes->get('dbsc_refresh_login')?->getPath());
        static::assertSame('/dbsc/secured/register', $routes->get('dbsc_register_secured')?->getPath());
        static::assertSame('/dbsc/secured/refresh', $routes->get('dbsc_refresh_secured')?->getPath());
    }

    #[Test]
    public function itServesTheWellKnownDocumentWhenFederationIsConfigured(): void
    {
        // Given a kernel that reuses the device keys of https://idp.example
        self::bootKernel([
            'federation' => [
                'provider_origin' => 'https://idp.example',
            ],
        ]);
        /** @var Router $router */
        $router = static::getContainer()->get('router');

        // Then the well-known route exists
        static::assertSame(
            '/.well-known/device-bound-sessions',
            $router->getRouteCollection()
                ->get('dbsc_well_known')?->getPath()
        );
    }

    #[Test]
    public function itServesNoWellKnownDocumentWithoutFederation(): void
    {
        // Given a kernel without federation configuration
        self::bootKernel();
        /** @var Router $router */
        $router = static::getContainer()->get('router');

        // Then the well-known route does not exist
        static::assertNull($router->getRouteCollection()->get('dbsc_well_known'));
    }

    #[Test]
    public function itRefusesTheInMemoryStoresOutsideTheDevAndTestEnvironments(): void
    {
        // Given the test configuration, which keeps the default in-memory stores, in the "prod" environment
        $kernel = new AppKernel('prod');

        // Then
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessage('must set "binding_repository" and "challenge_store" in the "prod" environment');

        // When
        $kernel->boot();
    }

    /**
     * Builds the test kernel with the `dbsc.federation` configuration passed as the `federation`
     * option of {@see bootKernel()}.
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
