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
use Cbox\WebhookSignature\ValueObjects\Headers;
use Cbox\WebhookSignature\ValueObjects\Secret;
use Cbox\WebhookSignature\ValueObjects\SecretSet;
use Cbox\WebhookSignature\ValueObjects\VerificationContext;
use Cbox\WebhookSignature\ValueObjects\VerifiedWebhook;
use Cbox\WebhookSignature\ValueObjects\WebhookMessage;

/**
 * Stripe webhooks.
 *
 * `Stripe-Signature: t=<unix>,v1=<hex>`, HMAC-SHA256 over `"{t}.{body}"`. Binding the
 * timestamp into the signed bytes is what gives the delivery an expiry: a captured
 * request cannot be re-dated without invalidating the MAC.
 *
 * The header may carry **several** `v1` values. That is not redundancy — it is how a
 * secret rotation is performed from the sending side, with the same body signed under
 * both the old and the new secret while the receiver catches up. A verifier that reads
 * only the first `v1` will reject half the traffic during a rotation, so every presented
 * signature is checked against every configured secret.
 *
 * Unknown scheme versions (a future `v2`) are ignored rather than trusted; if no `v1` is
 * present at all the delivery is refused as an unsupported version.
 */
class StripeScheme extends Scheme implements SignatureScheme, SignsWebhooks
{
    public const string SIGNATURE_HEADER = 'Stripe-Signature';

    public function name(): string
    {
        return 'stripe';
    }

    public function defaultTolerance(): ?int
    {
        return 300;
    }

    public function verify(WebhookMessage $message, SecretSet $secrets, VerificationContext $context): VerifiedWebhook
    {
        $this->requireSecrets($secrets);

        $header = $this->requireHeader($message, self::SIGNATURE_HEADER);
        [$rawTimestamp, $presented] = $this->parse($header);

        if ($rawTimestamp === null) {
            $this->refuse(FailureReason::MissingTimestamp);
        }

        if ($presented === []) {
            $this->refuse(FailureReason::UnsupportedVersion);
        }

        $timestamp = Timestamp::parse($rawTimestamp, $this->name());
        Timestamp::guardWindow($timestamp, $context, $this->name());

        $signed = $timestamp.'.'.$message->body;

        $matched = Hmac::match(
            $secrets,
            fn (Secret $secret): string => Hmac::compute($signed, $secret->value, Digest::Sha256, Encoding::Hex),
            $presented,
        );

        if ($matched === null) {
            $this->refuse(FailureReason::SignatureMismatch);
        }

        $payload = $message->json();
        $eventId = isset($payload['id']) && is_string($payload['id']) ? $payload['id'] : null;

        return new VerifiedWebhook(
            scheme: $this->name(),
            body: $message->body,
            timestamp: $timestamp,
            signature: $presented[0],
            eventId: $eventId,
            secretId: $matched->id,
        );
    }

    public function sign(WebhookMessage $message, Secret $secret, int $timestamp): Headers
    {
        $signature = Hmac::compute(
            $timestamp.'.'.$message->body,
            $secret->value,
            Digest::Sha256,
            Encoding::Hex,
        );

        return new Headers([
            self::SIGNATURE_HEADER => sprintf('t=%d,v1=%s', $timestamp, $signature),
        ]);
    }

    /**
     * Split `t=…,v1=…,v1=…` into its timestamp and every v1 signature.
     *
     * @return array{0: string|null, 1: list<string>}
     */
    private function parse(string $header): array
    {
        $timestamp = null;
        $signatures = [];

        foreach (explode(',', $header) as $part) {
            $pair = explode('=', trim($part), 2);

            if (count($pair) !== 2) {
                continue;
            }

            [$key, $value] = $pair;

            if ($key === 't' && $timestamp === null) {
                $timestamp = $value;
            } elseif ($key === 'v1' && Encoding::Hex->isWellFormed($value, Digest::Sha256)) {
                $signatures[] = $value;
            }
        }

        return [$timestamp, $signatures];
    }
}
