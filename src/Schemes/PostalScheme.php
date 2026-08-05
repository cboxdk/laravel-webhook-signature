<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\Schemes;

use Cbox\WebhookSignature\Contracts\SignatureScheme;
use Cbox\WebhookSignature\Enums\Digest;
use Cbox\WebhookSignature\Enums\FailureReason;
use Cbox\WebhookSignature\Support\Rsa;
use Cbox\WebhookSignature\ValueObjects\SecretSet;
use Cbox\WebhookSignature\ValueObjects\VerificationContext;
use Cbox\WebhookSignature\ValueObjects\VerifiedWebhook;
use Cbox\WebhookSignature\ValueObjects\WebhookMessage;

/**
 * Postal (postalserver.io) webhooks.
 *
 * The first asymmetric scheme here, and the reason this package is named for signatures
 * rather than for HMAC: Postal signs the raw body with its server's **private** key, and a
 * receiver verifies with the matching public key published by that Postal installation.
 *
 * Two practical consequences.
 *
 * The value you configure under `secrets` is a **public key**, not a secret. It is not
 * confidential, and possessing it does not let you forge a delivery — which is the point
 * of an asymmetric scheme, and why this one cannot sign. Copy the PEM from your Postal
 * installation's web interface, or fetch it from its API.
 *
 * Postal sends two headers: `X-Postal-Signature-256` (RSA-SHA256) and the older
 * `X-Postal-Signature` (RSA-SHA1). **When the SHA-256 header is present it is the only one
 * checked.** Falling back to SHA-1 after a failed SHA-256 check would let an attacker who
 * can strip or corrupt one header choose the weaker algorithm — the downgrade the newer
 * header exists to close. SHA-1 is honoured only when no SHA-256 header arrives at all, so
 * installations that have not upgraded still work.
 *
 * No timestamp is bound into the signature, so this scheme has no window and reports a
 * null default tolerance. Postal sends no delivery id either, so single-use enforcement
 * falls back to a digest of the signature.
 */
class PostalScheme extends Scheme implements SignatureScheme
{
    public const string SIGNATURE_HEADER = 'X-Postal-Signature-256';

    public const string LEGACY_SIGNATURE_HEADER = 'X-Postal-Signature';

    public function name(): string
    {
        return 'postal';
    }

    public function defaultTolerance(): ?int
    {
        return null;
    }

    public function verify(WebhookMessage $message, SecretSet $secrets, VerificationContext $context): VerifiedWebhook
    {
        $this->requireSecrets($secrets);

        [$presented, $digest] = $this->signature($message);

        $decoded = base64_decode($presented, true);

        if ($decoded === false || $decoded === '') {
            $this->refuse(FailureReason::MalformedSignature);
        }

        $matched = Rsa::match($secrets, $message->body, $decoded, $digest);

        if ($matched === null) {
            $this->refuse(FailureReason::SignatureMismatch);
        }

        return new VerifiedWebhook(
            scheme: $this->name(),
            body: $message->body,
            signature: $presented,
            secretId: $matched->id,
        );
    }

    /**
     * The signature to check and the digest it was made with.
     *
     * The SHA-256 header wins outright when present — it is not merely tried first. That
     * ordering is the downgrade defence, so it is decided here rather than left to the
     * verification loop.
     *
     * @return array{0: string, 1: Digest}
     */
    private function signature(WebhookMessage $message): array
    {
        $modern = $message->headers->get(self::SIGNATURE_HEADER);

        if ($modern !== null && $modern !== '') {
            return [$modern, Digest::Sha256];
        }

        return [$this->requireHeader($message, self::LEGACY_SIGNATURE_HEADER), Digest::Sha1];
    }
}
