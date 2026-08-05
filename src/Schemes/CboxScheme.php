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
 * The scheme Cbox products use for their own outbound webhooks.
 *
 * `X-Cbox-Signature: t=<unix>,v1=<hex>` with the timestamp repeated in
 * `X-Cbox-Timestamp`, HMAC-SHA256 over `"{t}.{body}"`.
 *
 * It is wire-compatible with the signing already deployed in the Cbox billing and
 * identity services, so adopting this package there is a substitution rather than a
 * migration — existing receivers keep verifying without changing anything.
 *
 * ## `X-Cbox-Timestamp` is informational, and this scheme ignores it
 *
 * The authoritative timestamp is the `t=` value inside `X-Cbox-Signature`, because that is
 * the one bound into the signed bytes: change it and the MAC no longer matches. The
 * separate `X-Cbox-Timestamp` header is emitted for wire compatibility and human
 * readability only — nothing signs it, so an attacker in the path can set it to anything.
 *
 * This scheme therefore never reads it, and a hand-written receiver for this format must
 * not either. Reading the standalone header would hand the attacker control of the
 * freshness check, which is the one thing the timestamp exists to prevent.
 *
 * If you are choosing a scheme for a new product rather than integrating with an existing
 * one, prefer {@see StandardWebhooksScheme}: it is an open specification with
 * implementations in several languages, so your receivers are not obliged to write a
 * verifier by hand.
 */
class CboxScheme extends Scheme implements SignatureScheme, SignsWebhooks
{
    public const string SIGNATURE_HEADER = 'X-Cbox-Signature';

    public const string TIMESTAMP_HEADER = 'X-Cbox-Timestamp';

    public function name(): string
    {
        return 'cbox';
    }

    public function defaultTolerance(): ?int
    {
        return 300;
    }

    public function verify(WebhookMessage $message, SecretSet $secrets, VerificationContext $context): VerifiedWebhook
    {
        $this->requireSecrets($secrets);

        [$rawTimestamp, $presented] = $this->parse($this->requireHeader($message, self::SIGNATURE_HEADER));

        if ($presented === null) {
            $this->refuse(FailureReason::MalformedSignature);
        }

        $timestamp = Timestamp::parse($rawTimestamp, $this->name());
        Timestamp::guardWindow($timestamp, $context, $this->name());

        $signed = $timestamp.'.'.$message->body;

        $matched = Hmac::match(
            $secrets,
            fn (Secret $secret): string => Hmac::compute($signed, $secret->value, Digest::Sha256, Encoding::Hex),
            [$presented],
        );

        if ($matched === null) {
            $this->refuse(FailureReason::SignatureMismatch);
        }

        $payload = $message->json();
        $eventId = isset($payload['event_id']) && is_string($payload['event_id']) ? $payload['event_id'] : null;

        return new VerifiedWebhook(
            scheme: $this->name(),
            body: $message->body,
            timestamp: $timestamp,
            signature: $presented,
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
            self::TIMESTAMP_HEADER => (string) $timestamp,
            self::SIGNATURE_HEADER => sprintf('t=%d,v1=%s', $timestamp, $signature),
        ]);
    }

    /**
     * @return array{0: string|null, 1: string|null}
     */
    private function parse(string $header): array
    {
        $timestamp = null;
        $signature = null;

        foreach (explode(',', $header) as $part) {
            $pair = explode('=', trim($part), 2);

            if (count($pair) !== 2) {
                continue;
            }

            [$key, $value] = $pair;

            if ($key === 't' && $timestamp === null) {
                $timestamp = $value;
            } elseif ($key === 'v1' && $signature === null && Encoding::Hex->isWellFormed($value, Digest::Sha256)) {
                $signature = $value;
            }
        }

        return [$timestamp, $signature];
    }
}
