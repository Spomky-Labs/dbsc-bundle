<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Http;

use InvalidArgumentException;
use function preg_match;
use function sprintf;
use function strtr;

/**
 * Header names used by the DBSC protocol.
 *
 * Earlier revisions of the specification used the `Sec-Session-*` prefix. This bundle follows
 * the current `Secure-Session-*` / `Sec-Secure-Session-*` naming, the one shipped by Chrome.
 *
 * @see https://w3c.github.io/webappsec-dbsc/
 */
final class SecureSessionHeaders
{
    /**
     * Response header emitted after a successful login to ask the browser to register a
     * device-bound key. Value example: `(ES256 RS256);challenge="...";path="/dbsc/register"`.
     */
    public const REGISTRATION = 'Secure-Session-Registration';

    /**
     * Request header carrying the DBSC session identifier on refresh.
     */
    public const SESSION_ID = 'Sec-Secure-Session-Id';

    /**
     * Response header carrying the challenge the browser must sign.
     */
    public const CHALLENGE = 'Secure-Session-Challenge';

    /**
     * Request header carrying the signed proof (a JWS) on registration and refresh.
     */
    public const RESPONSE = 'Secure-Session-Response';

    /**
     * Request header the browser sends when it could not run DBSC for a session and is therefore
     * letting the request through without the bound cookie. Its value is a structured-fields list
     * of reason tokens (`unreachable`, `server_error`, `quota_exceeded`) with a
     * `session_identifier` parameter. Informational only; the server is not required to act on it.
     */
    public const SKIPPED = 'Secure-Session-Skipped';

    /**
     * Media type of the JWS body posted by the browser.
     */
    public const JWT_CONTENT_TYPE = 'application/jwt';

    /**
     * The `typ` header value of a DBSC proof JWS.
     */
    public const JWT_TYPE = 'dbsc+jwt';

    /**
     * Formats a `Secure-Session-Challenge` value: the challenge as a structured-field string with
     * the session it is bound to in the required `id` parameter.
     */
    public static function challengeValue(string $challenge, string $sessionIdentifier): string
    {
        return sprintf('%s;id=%s', self::quotedString($challenge), self::quotedString($sessionIdentifier));
    }

    /**
     * Serializes a value as a structured-field string (RFC 8941 § 3.3.3): wrapped in double
     * quotes, with `"` and `\\` escaped. A value outside printable ASCII cannot be carried by a
     * structured-field string and is refused, so a value coming from outside the application can
     * neither close the string early nor add parameters to the header it is written in.
     */
    public static function quotedString(string $value): string
    {
        if (preg_match('/^[\x20-\x7E]*$/', $value) !== 1) {
            throw new InvalidArgumentException(
                'A structured-field string only carries printable ASCII characters.'
            );
        }

        return '"' . strtr($value, [
            '\\' => '\\\\',
            '"' => '\\"',
        ]) . '"';
    }
}
