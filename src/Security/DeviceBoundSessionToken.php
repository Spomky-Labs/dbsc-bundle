<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Security;

use Symfony\Component\Security\Core\Authentication\Token\RememberMeToken;

/**
 * The token produced when a request is authenticated from the device-bound cookie.
 *
 * It extends {@see RememberMeToken} so the authentication trust resolver classifies it as
 * `IS_AUTHENTICATED_REMEMBERED` and never `IS_AUTHENTICATED_FULLY`: a device-bound
 * re-authentication is automatic, exactly like remember-me, so routes guarded by
 * `IS_AUTHENTICATED_FULLY` still require a fresh interactive login.
 *
 * It carries the identifier of the binding it was authenticated from as a token attribute, so
 * logout can delete that binding.
 */
final class DeviceBoundSessionToken extends RememberMeToken
{
    /**
     * Name of the token (and passport) attribute holding the DBSC session identifier.
     */
    public const SESSION_IDENTIFIER = 'dbsc_session_identifier';
}
