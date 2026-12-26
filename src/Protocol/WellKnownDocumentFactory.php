<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Protocol;

use InvalidArgumentException;

/**
 * Builds the `/.well-known/device-bound-sessions` document from the `dbsc.federation`
 * configuration: a relying party's document carries `provider_origin`, the document of a site
 * that lets other origins register sessions for the entire site carries `registering_origins`.
 * A site is one or the other, never both.
 *
 * The document never carries `relying_origins`, the list a session provider publishes to let
 * other sites share its device keys: a DBSC proof names no audience, so a session provider could
 * not tell a proof made for its own session from one made for a relying party sharing its key.
 */
final class WellKnownDocumentFactory
{
    /**
     * @param list<string> $registeringOrigins
     *
     * @return array<string, mixed>|null null when federation is not configured (no document to serve)
     */
    public static function create(?string $providerOrigin, array $registeringOrigins): ?array
    {
        if ($providerOrigin !== null && $registeringOrigins !== []) {
            throw new InvalidArgumentException(
                'dbsc.federation: a site that names its session provider (provider_origin) cannot also list registering_origins.'
            );
        }

        if ($providerOrigin !== null) {
            return [
                'provider_origin' => $providerOrigin,
            ];
        }

        if ($registeringOrigins === []) {
            return null;
        }

        return [
            'registering_origins' => $registeringOrigins,
        ];
    }
}
