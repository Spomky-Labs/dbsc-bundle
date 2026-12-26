<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Controller;

use const JSON_UNESCAPED_SLASHES;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Response;

/**
 * Serves `/.well-known/device-bound-sessions`, the document a browser fetches (without
 * credentials) before letting this site, as a relying party, share the device key of the session
 * provider it names in `provider_origin`, or before accepting a session registered for the entire
 * site by one of its `registering_origins`. The document is built once from the
 * `dbsc.federation` configuration by {@see \SpomkyLabs\DbscBundle\Protocol\WellKnownDocumentFactory}.
 */
final readonly class WellKnownController
{
    /**
     * @param array<string, mixed> $document
     */
    public function __construct(
        private array $document,
    ) {
    }

    public function __invoke(): Response
    {
        $response = new JsonResponse();
        $response->setEncodingOptions(JSON_UNESCAPED_SLASHES);

        return $response->setData($this->document);
    }
}
