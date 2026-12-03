<?php

declare(strict_types=1);

namespace SpomkyLabs\DbscBundle\Jwt;

use function base64_decode;
use function hash_equals;
use function in_array;
use function is_array;
use function is_string;
use Jose\Component\Core\JWK;
use Jose\Component\Signature\JWS;
use Jose\Component\Signature\JWSVerifier;
use Jose\Component\Signature\Serializer\CompactSerializer;
use const JSON_THROW_ON_ERROR;
use JsonException;
use function ltrim;
use SpomkyLabs\DbscBundle\Exception\InvalidProofException;
use SpomkyLabs\DbscBundle\Http\SecureSessionHeaders;
use function sprintf;
use function strlen;
use function strtr;
use Throwable;

/**
 * Verifies the JWS proofs exchanged by the browser:
 *  - registration: the key is embedded in the proof and the signature proves possession;
 *  - refresh: the signature is checked against the previously stored device key.
 *
 * The key embedded in a registration proof is reduced to the public members of a supported key
 * type before it is used or stored, so the binding never keeps private parameters or arbitrary
 * client-supplied data, and an RSA key below the minimum size is refused.
 */
final readonly class DeviceProofVerifier implements DeviceProofVerifierInterface
{
    /**
     * Public members kept for each supported key type.
     */
    private const PUBLIC_MEMBERS = [
        'EC' => ['kty', 'crv', 'x', 'y'],
        'RSA' => ['kty', 'n', 'e'],
        'OKP' => ['kty', 'crv', 'x'],
    ];

    /**
     * Minimum RSA modulus size, in bytes (2048 bits).
     */
    private const MIN_RSA_MODULUS_BYTES = 256;

    private CompactSerializer $serializer;

    private JWSVerifier $verifier;

    public function __construct(
        private AlgorithmProviderInterface $algorithmProvider,
    ) {
        $this->serializer = new CompactSerializer();
        $this->verifier = new JWSVerifier($this->algorithmProvider->getManager());
    }

    /**
     * Verifies a registration proof, returning the embedded device public key and claims. When
     * `$expectedAudience` is given and the proof carries an `aud` claim, the two must match.
     */
    public function verifyRegistration(string $token, ?string $expectedAudience = null): DeviceProof
    {
        [$jws, $claims] = $this->parse($token);

        $jwk = $this->extractEmbeddedKey($jws, $claims);
        if (! $this->verifier->verifyWithKey($jws, new JWK($jwk), 0)) {
            throw InvalidProofException::badSignature();
        }

        $proof = new DeviceProof($jwk, $claims);
        $this->assertAudience($proof, $expectedAudience);

        return $proof;
    }

    /**
     * Verifies a refresh proof against the device key recorded at registration. When
     * `$expectedAudience` is given and the proof carries an `aud` claim, the two must match.
     *
     * @param array<string, mixed> $boundKey the stored device public key (JWK)
     */
    public function verifyRefresh(string $token, array $boundKey, ?string $expectedAudience = null): DeviceProof
    {
        [$jws, $claims] = $this->parse($token);

        if (! $this->verifier->verifyWithKey($jws, new JWK($boundKey), 0)) {
            throw InvalidProofException::badSignature();
        }

        $proof = new DeviceProof($boundKey, $claims);
        $this->assertAudience($proof, $expectedAudience);

        return $proof;
    }

    /**
     * Rejects a proof whose `aud` claim, when present, does not match the endpoint it was sent to.
     * A missing claim is tolerated: not every browser sets it, and the single-use challenge already
     * binds the proof to a context.
     */
    private function assertAudience(DeviceProof $proof, ?string $expectedAudience): void
    {
        $audience = $proof->audience();
        if ($expectedAudience === null || $audience === null) {
            return;
        }

        if (! hash_equals($expectedAudience, $audience)) {
            throw InvalidProofException::audienceMismatch($expectedAudience, $audience);
        }
    }

    /**
     * @return array{0: JWS, 1: array<string, mixed>}
     */
    private function parse(string $token): array
    {
        if ($token === '') {
            throw InvalidProofException::malformed('empty token');
        }

        try {
            $jws = $this->serializer->unserialize($token);
        } catch (Throwable $e) {
            throw InvalidProofException::malformed($e->getMessage());
        }

        if ($jws->countSignatures() < 1) {
            throw InvalidProofException::malformed('no signature');
        }

        $header = $jws->getSignature(0)
            ->getProtectedHeader();

        $type = $header['typ'] ?? null;
        if ($type !== SecureSessionHeaders::JWT_TYPE) {
            throw InvalidProofException::unsupportedType(is_string($type) ? $type : 'none');
        }

        $alg = $header['alg'] ?? null;
        if (! is_string($alg) || ! in_array($alg, $this->algorithmProvider->getAllowedNames(), true)) {
            throw InvalidProofException::unsupportedAlgorithm(is_string($alg) ? $alg : 'none');
        }

        $payload = $jws->getPayload();
        if ($payload === null) {
            throw InvalidProofException::malformed('missing payload');
        }

        try {
            $claims = json_decode($payload, true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw InvalidProofException::malformed('payload is not JSON: ' . $e->getMessage());
        }

        if (! is_array($claims)) {
            throw InvalidProofException::malformed('payload is not an object');
        }

        /** @var array<string, mixed> $claims */
        return [$jws, $claims];
    }

    /**
     * Extracts the public key the browser embedded in a registration proof. The current DBSC
     * draft carries it as a `jwk` protected header; an older revision used a `key` payload claim,
     * still accepted as a fallback for compatibility.
     *
     * @param array<string, mixed> $claims
     *
     * @return array<string, mixed>
     */
    private function extractEmbeddedKey(JWS $jws, array $claims): array
    {
        $key = $jws->getSignature(0)
            ->getProtectedHeader()['jwk'] ?? $claims['key'] ?? null;
        if (! is_array($key) || $key === []) {
            throw InvalidProofException::missingKey();
        }

        /** @var array<string, mixed> $key */
        return $this->normalizeKey($key);
    }

    /**
     * Reduces a client-supplied JWK to the public members of its key type.
     *
     * @param array<string, mixed> $key
     *
     * @return array<string, string>
     */
    private function normalizeKey(array $key): array
    {
        $type = $key['kty'] ?? null;
        if (! is_string($type) || ! isset(self::PUBLIC_MEMBERS[$type])) {
            throw InvalidProofException::unsupportedKey('unknown key type');
        }

        $normalized = [];
        foreach (self::PUBLIC_MEMBERS[$type] as $member) {
            $value = $key[$member] ?? null;
            if (! is_string($value) || $value === '') {
                throw InvalidProofException::unsupportedKey(sprintf('missing "%s"', $member));
            }
            $normalized[$member] = $value;
        }

        if ($type === 'RSA') {
            $modulus = base64_decode(strtr($normalized['n'] ?? '', '-_', '+/'), true);
            if ($modulus === false || strlen(ltrim($modulus, "\0")) < self::MIN_RSA_MODULUS_BYTES) {
                throw InvalidProofException::unsupportedKey('RSA modulus shorter than 2048 bits');
            }
        }

        return $normalized;
    }
}
