<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\Schemes;

use Cbox\WebhookSignature\Contracts\SignatureScheme;
use Cbox\WebhookSignature\Contracts\SignsWebhooks;
use Cbox\WebhookSignature\Enums\Digest;
use Cbox\WebhookSignature\Enums\Encoding;
use Cbox\WebhookSignature\Enums\FailureReason;
use Cbox\WebhookSignature\Support\Hmac;
use Cbox\WebhookSignature\ValueObjects\Headers;
use Cbox\WebhookSignature\ValueObjects\Secret;
use Cbox\WebhookSignature\ValueObjects\SecretSet;
use Cbox\WebhookSignature\ValueObjects\VerificationContext;
use Cbox\WebhookSignature\ValueObjects\VerifiedWebhook;
use Cbox\WebhookSignature\ValueObjects\WebhookMessage;

/**
 * Shopify webhooks.
 *
 * `X-Shopify-Hmac-Sha256: <base64>`, HMAC-SHA256 over the raw body. Base64, not hex —
 * the single most common mistake when porting a GitHub-shaped verifier to Shopify, and
 * one that produces a signature of the right algorithm and the wrong encoding, so it
 * fails every time with no obvious cause.
 *
 * No timestamp is bound into the signature, so there is no window. The event id comes
 * from `X-Shopify-Webhook-Id`, which Shopify keeps stable across its retries of the same
 * event — making it the right key for both the replay guard and your own idempotency.
 */
class ShopifyScheme extends Scheme implements SignatureScheme, SignsWebhooks
{
    public const string SIGNATURE_HEADER = 'X-Shopify-Hmac-Sha256';

    public const string EVENT_ID_HEADER = 'X-Shopify-Webhook-Id';

    public function name(): string
    {
        return 'shopify';
    }

    public function defaultTolerance(): ?int
    {
        return null;
    }

    public function verify(WebhookMessage $message, SecretSet $secrets, VerificationContext $context): VerifiedWebhook
    {
        $this->requireSecrets($secrets);

        $presented = $this->requireWellFormed(
            $this->requireHeader($message, self::SIGNATURE_HEADER),
            Encoding::Base64,
            Digest::Sha256,
        );

        $matched = Hmac::match(
            $secrets,
            fn (Secret $secret): string => Hmac::compute($message->body, $secret->value, Digest::Sha256, Encoding::Base64),
            [$presented],
        );

        if ($matched === null) {
            $this->refuse(FailureReason::SignatureMismatch);
        }

        return new VerifiedWebhook(
            scheme: $this->name(),
            body: $message->body,
            signature: $presented,
            eventId: $message->headers->get(self::EVENT_ID_HEADER),
            secretId: $matched->id,
        );
    }

    public function sign(WebhookMessage $message, Secret $secret, int $timestamp): Headers
    {
        return new Headers([
            self::SIGNATURE_HEADER => Hmac::compute(
                $message->body,
                $secret->value,
                Digest::Sha256,
                Encoding::Base64,
            ),
        ]);
    }
}
