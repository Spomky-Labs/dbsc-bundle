<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Session;

use function preg_match;
use function strrpos;
use function substr;

/**
 * Format of the bound-cookie token: an opaque random part followed by the Unix time the token was
 * issued at, as `<random>.<issued-at>`.
 *
 * The issue time travels inside the value stored in the binding, so the server enforces the
 * cookie lifetime itself instead of relying on the expiry it asked the browser to honour: a copied
 * cookie replayed by another client is refused once that lifetime has passed, even if the
 * legitimate browser never refreshes. The issue time cannot be altered, because a token is only
 * accepted when it matches the stored value byte for byte. Carrying it in the value keeps the
 * SessionBindingRepository contract and existing storage unchanged.
 */
final class BoundCookieToken
{
    private const SEPARATOR = '.';

    /**
     * Builds the token value from a random part and its issue time.
     */
    public static function create(string $random, int $issuedAt): string
    {
        return $random . self::SEPARATOR . $issuedAt;
    }

    /**
     * Returns the issue time carried by the token, or null when it carries none (a token issued
     * before tokens were stamped, or a malformed value). Such a token must be refused.
     */
    public static function issuedAt(string $token): ?int
    {
        $position = strrpos($token, self::SEPARATOR);
        if ($position === false) {
            return null;
        }

        $issuedAt = substr($token, $position + 1);
        if (preg_match('/^\d{1,18}$/', $issuedAt) !== 1) {
            return null;
        }

        return (int) $issuedAt;
    }
}
