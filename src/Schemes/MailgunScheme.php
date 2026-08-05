<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\Schemes;

use Cbox\WebhookSignature\Contracts\SignatureScheme;
use Cbox\WebhookSignature\Contracts\SignsWebhooks;
use Cbox\WebhookSignature\Enums\Digest;
use Cbox\WebhookSignature\Enums\Encoding;
use Cbox\WebhookSignature\Enums\FailureReason;
use Cbox\WebhookSignature\Support\Hmac;
use Cbox\WebhookSignature\Support\Timestamp;
use Cbox\WebhookSignature\ValueObjects\Secret;
use Cbox\WebhookSignature\ValueObjects\SecretSet;
use Cbox\WebhookSignature\ValueObjects\VerificationContext;
use Cbox\WebhookSignature\ValueObjects\VerifiedWebhook;
use Cbox\WebhookSignature\ValueObjects\WebhookMessage;

/**
 * Mailgun webhooks.
 *
 * Verify-only, and the reason {@see SignsWebhooks} is a
 * separate interface: Mailgun carries the signature *inside* the JSON body rather than in
 * a header, so producing one means rewriting the payload, not attaching headers. Rather
 * than bend the signing contract into a shape that returns a body, this scheme simply
 * does not implement it.
 *
 * The signed bytes are the concatenation of the timestamp and a per-delivery token —
 * `signature.timestamp` and `signature.token` in the payload — HMAC-SHA256 with the
 * account's webhook signing key, hex encoded. Note that the payload itself is *not*
 * signed. What the signature proves is that Mailgun issued this token at this time, so
 * the token is the only meaningful replay key, and it is surfaced as the event id.
 *
 * Both a top-level `{timestamp, token, signature}` object and the nested
 * `{"signature": {...}}` envelope Mailgun sends today are accepted.
 */
class MailgunScheme extends Scheme implements SignatureScheme
{
    public function name(): string
    {
        return 'mailgun';
    }

    public function defaultTolerance(): ?int
    {
        return 300;
    }

    public function verify(WebhookMessage $message, SecretSet $secrets, VerificationContext $context): VerifiedWebhook
    {
        $this->requireSecrets($secrets);

        $payload = $message->json();

        if ($payload === null) {
            $this->refuse(FailureReason::MalformedBody);
        }

        $envelope = $payload['signature'] ?? $payload;

        if (! is_array($envelope)) {
            $this->refuse(FailureReason::MalformedBody);
        }

        $token = $envelope['token'] ?? null;
        $rawTimestamp = $envelope['timestamp'] ?? null;
        $presented = $envelope['signature'] ?? null;

        if (! is_string($token) || $token === '' || ! is_string($presented)) {
            $this->refuse(FailureReason::MalformedSignature);
        }

        $presented = $this->requireWellFormed($presented, Encoding::Hex, Digest::Sha256);

        $timestamp = Timestamp::parse(
            is_string($rawTimestamp) ? $rawTimestamp : (is_int($rawTimestamp) ? (string) $rawTimestamp : null),
            $this->name(),
        );
        Timestamp::guardWindow($timestamp, $context, $this->name());

        $signed = $timestamp.$token;

        $matched = Hmac::match(
            $secrets,
            fn (Secret $secret): string => Hmac::compute($signed, $secret->value, Digest::Sha256, Encoding::Hex),
            [$presented],
        );

        if ($matched === null) {
            $this->refuse(FailureReason::SignatureMismatch);
        }

        return new VerifiedWebhook(
            scheme: $this->name(),
            body: $message->body,
            timestamp: $timestamp,
            signature: $presented,
            eventId: $token,
            secretId: $matched->id,
        );
    }
}
