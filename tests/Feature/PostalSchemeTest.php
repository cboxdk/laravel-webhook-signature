<?php

declare(strict_types=1);

use Cbox\WebhookSignature\Contracts\Webhooks;
use Cbox\WebhookSignature\Enums\FailureReason;
use Cbox\WebhookSignature\Exceptions\ConfigurationError;
use Cbox\WebhookSignature\Exceptions\SignatureVerificationFailed;
use Cbox\WebhookSignature\Schemes\PostalScheme;
use Cbox\WebhookSignature\ValueObjects\Secret;
use Cbox\WebhookSignature\ValueObjects\SecretSet;
use Cbox\WebhookSignature\ValueObjects\VerificationContext;
use Cbox\WebhookSignature\ValueObjects\WebhookMessage;

/**
 * Postal's asymmetric scheme, and specifically the downgrade path its two headers create.
 *
 * The conformance vectors live in CrossImplementationVectorsTest; these cover the
 * behaviour that a vector cannot express — what happens when a signature is wrong, when
 * the wrong key is configured, and when both headers arrive at once.
 */
/**
 * A throwaway keypair. Fine for negative cases: nothing here claims conformance, it only
 * needs a key that is genuinely not the one the message was signed with.
 *
 * @return array{0: string, 1: Closure(string, int): string}
 */
function postalKeypair(): array
{
    $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    $details = openssl_pkey_get_details($key);

    $sign = function (string $body, int $algorithm) use ($key): string {
        openssl_sign($body, $signature, $key, $algorithm);

        return base64_encode($signature);
    };

    return [is_array($details) && is_string($details['key']) ? $details['key'] : '', $sign];
}

it('does not fall back to SHA-1 when the SHA-256 signature fails', function () {
    // The downgrade this closes: an attacker who can corrupt the stronger header must not
    // be able to have the weaker one honoured instead. A valid SHA-1 signature — the real
    // one, from the real key — must not rescue a bad SHA-256 header.
    [$publicKey, $sign] = postalKeypair();
    [, $signWithOtherKey] = postalKeypair();

    $body = '{"event":"MessageSent"}';

    expect(fn () => (new PostalScheme)->verify(
        WebhookMessage::make($body, [
            'X-Postal-Signature-256' => $signWithOtherKey($body, OPENSSL_ALGO_SHA256),
            'X-Postal-Signature' => $sign($body, OPENSSL_ALGO_SHA1),
        ]),
        SecretSet::of($publicKey),
        new VerificationContext(now: 1_735_689_600),
    ))->toThrow(SignatureVerificationFailed::class);
});

it('prefers the SHA-256 header when both are valid', function () {
    [$publicKey, $sign] = postalKeypair();
    $body = '{"event":"MessageSent"}';

    $verified = (new PostalScheme)->verify(
        WebhookMessage::make($body, [
            'X-Postal-Signature-256' => $sign($body, OPENSSL_ALGO_SHA256),
            'X-Postal-Signature' => $sign($body, OPENSSL_ALGO_SHA1),
        ]),
        SecretSet::of($publicKey),
        new VerificationContext(now: 1_735_689_600),
    );

    expect($verified->signature)->toBe($sign($body, OPENSSL_ALGO_SHA256));
});

it('refuses a body altered after signing', function () {
    [$publicKey, $sign] = postalKeypair();
    $body = '{"event":"MessageSent","payload":{"recipient":"alice@example.com"}}';
    $signature = $sign($body, OPENSSL_ALGO_SHA256);

    $tampered = str_replace('alice@example.com', 'mallory@evil.test', $body);

    expect(fn () => (new PostalScheme)->verify(
        WebhookMessage::make($tampered, ['X-Postal-Signature-256' => $signature]),
        SecretSet::of($publicKey),
        new VerificationContext(now: 1_735_689_600),
    ))->toThrow(SignatureVerificationFailed::class);
});

it('refuses a signature made with a different key', function () {
    [$publicKey] = postalKeypair();
    [, $signWithOtherKey] = postalKeypair();
    $body = '{"event":"MessageSent"}';

    expect(fn () => (new PostalScheme)->verify(
        WebhookMessage::make($body, ['X-Postal-Signature-256' => $signWithOtherKey($body, OPENSSL_ALGO_SHA256)]),
        SecretSet::of($publicKey),
        new VerificationContext(now: 1_735_689_600),
    ))->toThrow(SignatureVerificationFailed::class);
});

it('accepts either key while a Postal installation rotates its own', function () {
    // Key rotation applies to asymmetric schemes too — the installation's key changes and
    // the receiver has to accept both until it has.
    [$oldKey] = postalKeypair();
    [$newKey, $signWithNew] = postalKeypair();
    $body = '{"event":"MessageSent"}';

    $verified = (new PostalScheme)->verify(
        WebhookMessage::make($body, ['X-Postal-Signature-256' => $signWithNew($body, OPENSSL_ALGO_SHA256)]),
        SecretSet::of(new Secret($oldKey, 'previous'), new Secret($newKey, 'rotated')),
        new VerificationContext(now: 1_735_689_600),
    );

    expect($verified->secretId)->toBe('rotated');
});

it('refuses malformed base64 without throwing anything but a verification failure', function () {
    [$publicKey] = postalKeypair();

    try {
        (new PostalScheme)->verify(
            WebhookMessage::make('{}', ['X-Postal-Signature-256' => '%%% not base64 %%%']),
            SecretSet::of($publicKey),
            new VerificationContext(now: 1_735_689_600),
        );

        throw new RuntimeException('Malformed base64 should be refused.');
    } catch (SignatureVerificationFailed $e) {
        expect($e->reason)->toBe(FailureReason::MalformedSignature);
    }
});

it('refuses everything when the configured key is not a valid public key', function () {
    expect(fn () => (new PostalScheme)->verify(
        WebhookMessage::make('{}', ['X-Postal-Signature-256' => base64_encode(str_repeat("\x01", 256))]),
        SecretSet::of('not a PEM at all'),
        new VerificationContext(now: 1_735_689_600),
    ))->toThrow(SignatureVerificationFailed::class);
});

it('refuses when neither signature header is present', function () {
    [$publicKey] = postalKeypair();

    try {
        (new PostalScheme)->verify(
            WebhookMessage::make('{}'),
            SecretSet::of($publicKey),
            new VerificationContext(now: 1_735_689_600),
        );

        throw new RuntimeException('An unsigned Postal delivery should be refused.');
    } catch (SignatureVerificationFailed $e) {
        expect($e->reason)->toBe(FailureReason::MissingSignature);
    }
});

it('cannot sign, because we do not hold the private key', function () {
    // Not a limitation to work around: it is the property that makes the scheme worth
    // having. Possessing the configured public key does not let anyone forge a delivery.
    $this->fakeWebhookEndpoint('postal', 'postal', '-----BEGIN PUBLIC KEY-----');

    expect(fn () => app(Webhooks::class)->sign('postal', '{}'))
        ->toThrow(ConfigurationError::class, 'verify-only');
});

it('binds no timestamp, and says so rather than implying a window', function () {
    expect((new PostalScheme)->defaultTolerance())->toBeNull();
});
