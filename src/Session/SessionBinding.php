<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Session;

use SpomkyLabs\DbscBundle\Jwt\DeviceProof;
use SpomkyLabs\DbscBundle\Jwt\JwkThumbprint;

/**
 * The association between a DBSC session and the device-bound public key that must sign
 * every refresh. This is the record an attacker cannot forge without the TPM-held private key.
 *
 * A session registered with the `none` algorithm (allowed only when `none` is listed in the
 * firewall's `algorithms`) records the {@see DeviceProof::UNBOUND_KEY} placeholder instead: it
 * gets the session-management semantics of DBSC but no cookie-theft protection, and
 * {@see isDeviceBound()} lets the application tell the two apart.
 *
 * @phpstan-type Jwk array<string, mixed>
 */
final readonly class SessionBinding
{
    /**
     * @param Jwk         $publicKeyJwk the device public key, as a JWK array
     * @param string|null $cookieToken  the digest of the current bound-cookie token, as returned
     *                                  by {@see BoundCookieToken::hash()}, never the token itself
     */
    public function __construct(
        public string $sessionIdentifier,
        public array $publicKeyJwk,
        public ?string $userIdentifier = null,
        public ?int $createdAt = null,
        public ?string $cookieToken = null,
    ) {
    }

    /**
     * False for a session registered with the `none` algorithm: its refreshes are unsigned, so a
     * stolen cookie can be refreshed from anywhere. Applications may require a device-bound
     * session for sensitive actions.
     */
    public function isDeviceBound(): bool
    {
        return ($this->publicKeyJwk['kty'] ?? null) !== DeviceProof::UNBOUND_KEY['kty'];
    }

    /**
     * SHA-256 JWK thumbprint of the device key. A session provider hands it, with the session
     * identifier, to a relying party that wants to register a session sharing this key (the
     * `provider_key` / `provider_session_id` registration parameters).
     */
    public function keyThumbprint(): string
    {
        return JwkThumbprint::sha256($this->publicKeyJwk);
    }

    /**
     * Whether the binding has outlived the durable session lifetime. A null lifetime, or a
     * binding without a creation time, never expires.
     */
    public function isExpired(?int $sessionLifetime, int $now): bool
    {
        return $sessionLifetime !== null
            && $this->createdAt !== null
            && $now >= $this->createdAt + $sessionLifetime;
    }

    /**
     * Name of the HTTP session attribute that remembers which binding was registered from that
     * session, so logout can delete it even when the bound cookie is not sent.
     */
    public static function sessionAttribute(string $cookieName): string
    {
        return '_dbsc.session_identifier.' . $cookieName;
    }

    /**
     * Returns a copy of the binding with a rotated bound-cookie token. A repository uses it to
     * apply {@see SessionBindingRepository::rotateCookieToken()} to a binding it holds; it must
     * not be used to save back a binding read earlier, which could restore a revoked one.
     */
    public function withCookieToken(string $cookieToken): self
    {
        return new self(
            $this->sessionIdentifier,
            $this->publicKeyJwk,
            $this->userIdentifier,
            $this->createdAt,
            $cookieToken
        );
    }
}
