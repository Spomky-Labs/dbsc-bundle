<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Session;

use function hash;
use function preg_match;
use function strrpos;
use function substr;

/**
 * Format of the bound-cookie token: an opaque random part followed by the Unix time the token was
 * issued at, as `<random>.<issued-at>`.
 *
 * The issue time travels inside the cookie value, so the server enforces the cookie lifetime
 * itself instead of relying on the expiry it asked the browser to honour: a copied cookie replayed
 * by another client is refused once that lifetime has passed, even if the legitimate browser never
 * refreshes. The issue time cannot be altered, because a token is only accepted when the digest of
 * the whole value matches the one recorded in the binding.
 *
 * Only that digest is stored: the binding store never holds a value that could be replayed as a
 * cookie, so reading the store does not yield live sessions.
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
     * Returns the digest recorded in the binding and used to look a presented cookie up: the
     * lowercase hexadecimal SHA-256 of the whole token (64 characters). The token is a high-entropy
     * random value, so a plain digest is enough.
     */
    public static function hash(string $token): string
    {
        return hash('sha256', $token);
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
