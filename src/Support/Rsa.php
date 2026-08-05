<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\Support;

use Cbox\WebhookSignature\Enums\Digest;
use Cbox\WebhookSignature\ValueObjects\Secret;
use Cbox\WebhookSignature\ValueObjects\SecretSet;
use OpenSSLAsymmetricKey;

/**
 * The only place an asymmetric signature is verified — the counterpart to {@see Hmac} for
 * providers that sign with a private key rather than a shared secret.
 *
 * Everything is delegated to OpenSSL: `openssl_pkey_get_public()` to parse the key and
 * `openssl_verify()` to check the signature. No padding, no ASN.1 and no digest handling
 * is implemented here.
 *
 * Note what does *not* apply, unlike HMAC. There is no secret on this side of the
 * exchange — the configured value is a public key — so a timing difference reveals nothing
 * an attacker cannot already compute for themselves, and `openssl_verify` is used directly
 * rather than through a constant-time comparison.
 *
 * What still applies is the algorithm allow-list. The digest is fixed by the header the
 * scheme decided to honour, never read from data the caller controls.
 */
class Rsa
{
    /**
     * The first configured public key that validates this signature, or null.
     *
     * Several keys are supported for the same reason the HMAC path takes a set: a key
     * rotation cannot be atomic across two systems, so both have to be accepted while the
     * sender moves.
     *
     * @param  string  $signature  raw signature bytes, already base64-decoded
     */
    public static function match(SecretSet $keys, string $data, string $signature, Digest $digest): ?Secret
    {
        if ($signature === '') {
            return null;
        }

        foreach ($keys as $key) {
            $public = openssl_pkey_get_public($key->value);

            if ($public instanceof OpenSSLAsymmetricKey && self::verify($public, $data, $signature, $digest)) {
                return $key;
            }
        }

        return null;
    }

    private static function verify(OpenSSLAsymmetricKey $key, string $data, string $signature, Digest $digest): bool
    {
        return openssl_verify($data, $signature, $key, match ($digest) {
            Digest::Sha1 => OPENSSL_ALGO_SHA1,
            Digest::Sha256 => OPENSSL_ALGO_SHA256,
            Digest::Sha512 => OPENSSL_ALGO_SHA512,
        }) === 1;
    }
}
