<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Tests;

use function hash;
use function serialize;
use SpomkyLabs\DbscBundle\SpomkyLabsDbscBundle;
use Symfony\Bundle\FrameworkBundle\FrameworkBundle;
use Symfony\Bundle\SecurityBundle\SecurityBundle;
use Symfony\Component\Config\Loader\LoaderInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\HttpKernel\Bundle\BundleInterface;
use Symfony\Component\HttpKernel\Kernel;

/**
 * Test kernel loading tests/config.php, without federation unless built by
 * {@see withFederation()}.
 *
 * @internal
 */
final class AppKernel extends Kernel
{
    /**
     * @var array<string, mixed> the `dbsc.federation` configuration
     */
    private array $federation = [];

    public function __construct(string $environment)
    {
        parent::__construct($environment, false);
    }

    /**
     * A kernel with the given `dbsc.federation` configuration.
     *
     * @param array<string, mixed> $federation
     */
    public static function withFederation(string $environment, array $federation): self
    {
        $kernel = new self($environment);
        $kernel->federation = $federation;

        return $kernel;
    }

    /**
     * @return BundleInterface[]
     */
    public function registerBundles(): array
    {
        return [new FrameworkBundle(), new SecurityBundle(), new SpomkyLabsDbscBundle()];
    }

    /**
     * One cache directory per federation configuration: a kernel built without debug never checks
     * whether its compiled container is still fresh, so two configurations must not share one.
     */
    public function getCacheDir(): string
    {
        return parent::getCacheDir() . '/' . hash('xxh128', serialize($this->federation));
    }

    public function registerContainerConfiguration(LoaderInterface $loader): void
    {
        $loader->load(__DIR__ . '/config.php');
        $federation = $this->federation;
        $loader->load(static function (ContainerBuilder $container) use ($federation): void {
            $container->loadFromExtension('dbsc', [
                'federation' => $federation,
            ]);
        });
    }
}
