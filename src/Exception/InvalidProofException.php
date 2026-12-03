<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Exception;

use function sprintf;

final class InvalidProofException extends DbscException
{
    public static function malformed(string $reason): self
    {
        return new self(sprintf('Malformed DBSC proof: %s.', $reason));
    }

    public static function unsupportedType(string $type): self
    {
        return new self(sprintf('Unexpected JWS "typ": "%s".', $type));
    }

    public static function unsupportedAlgorithm(string $algorithm): self
    {
        return new self(sprintf('Unsupported signature algorithm: "%s".', $algorithm));
    }

    public static function missingKey(): self
    {
        return new self('The registration proof does not embed a public key.');
    }

    public static function unexpectedKey(): self
    {
        return new self('A registration proof made with the "none" algorithm must not embed a public key.');
    }

    public static function keyAlgorithmMismatch(string $algorithm, string $keyType): self
    {
        return new self(sprintf('The proof algorithm "%s" cannot be verified with a "%s" key.', $algorithm, $keyType));
    }

    public static function unsupportedKey(string $reason): self
    {
        return new self(sprintf('Unsupported device public key: %s.', $reason));
    }

    public static function badSignature(): self
    {
        return new self('The proof signature could not be verified against the device key.');
    }

    public static function authorizationMismatch(): self
    {
        return new self('The registration proof does not echo the expected "authorization" value.');
    }

    public static function providerKeyMismatch(): self
    {
        return new self('The registration proof does not embed the key announced as "provider_key".');
    }

    public static function missingAudience(): self
    {
        return new self('The proof carries no "aud" claim, and the firewall requires one.');
    }

    public static function audienceMismatch(string $expected, string $actual): self
    {
        return new self(sprintf('The proof "aud" is "%s", expected "%s".', $actual, $expected));
    }
}
