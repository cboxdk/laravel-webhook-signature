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
use Random\RandomException;

/**
 * The Standard Webhooks signature scheme (standardwebhooks.com).
 *
 * Three headers — `webhook-id`, `webhook-timestamp`, `webhook-signature` — with the MAC
 * computed over `"{id}.{timestamp}.{body}"` and rendered base64 behind a `v1,` version
 * marker. Binding the message id as well as the timestamp is what makes the id
 * non-forgeable, which in turn makes it usable as an idempotency key rather than merely a
 * hint.
 *
 * Two details this scheme handles that a naive implementation misses:
 *
 * - The secret is distributed with a `whsec_` prefix and the part after the prefix is
 *   **base64**. The HMAC key is the decoded bytes, not the printable string. Using the
 *   string verbatim produces a stable, wrong signature.
 * - The signature header is a space-separated list, because a sender rotating its secret
 *   sends the same message signed under both. Every entry is checked.
 *
 * The legacy `svix-*` header names are accepted as aliases, since senders migrated at
 * different times and both are in the wild.
 *
 * Verified against the test vector published with the specification (see
 * tests/Feature/PublishedVectorsTest.php).
 */
class StandardWebhooksScheme extends Scheme implements SignatureScheme, SignsWebhooks
{
    public const string ID_HEADER = 'webhook-id';

    public const string TIMESTAMP_HEADER = 'webhook-timestamp';

    public const string SIGNATURE_HEADER = 'webhook-signature';

    private const string SECRET_PREFIX = 'whsec_';

    private const string VERSION = 'v1';

    public function name(): string
    {
        return 'standard-webhooks';
    }

    public function defaultTolerance(): ?int
    {
        return 300;
    }

    public function verify(WebhookMessage $message, SecretSet $secrets, VerificationContext $context): VerifiedWebhook
    {
        $this->requireSecrets($secrets);

        $id = $message->headers->first(self::ID_HEADER, 'svix-id');

        if ($id === null || $id === '') {
            $this->refuse(FailureReason::MalformedSignature);
        }

        $timestamp = Timestamp::parse(
            $message->headers->first(self::TIMESTAMP_HEADER, 'svix-timestamp'),
            $this->name(),
        );
        Timestamp::guardWindow($timestamp, $context, $this->name());

        $presented = $this->versionedSignatures(
            $this->requireHeader($message, self::SIGNATURE_HEADER, 'svix-signature')
        );

        if ($presented === []) {
            $this->refuse(FailureReason::UnsupportedVersion);
        }

        $signed = $id.'.'.$timestamp.'.'.$message->body;

        $matched = Hmac::match(
            $secrets,
            fn (Secret $secret): string => Hmac::compute($signed, $this->key($secret), Digest::Sha256, Encoding::Base64),
            $presented,
        );

        if ($matched === null) {
            $this->refuse(FailureReason::SignatureMismatch);
        }

        return new VerifiedWebhook(
            scheme: $this->name(),
            body: $message->body,
            timestamp: $timestamp,
            signature: $presented[0],
            eventId: $id,
            secretId: $matched->id,
        );
    }

    /**
     * @throws RandomException
     */
    public function sign(WebhookMessage $message, Secret $secret, int $timestamp): Headers
    {
        // The id is part of the signed bytes, so it has to be decided here rather than by
        // the caller after the fact. When the message already carries one (a resend of
        // the same logical event) it is preserved, so the signature stays reproducible.
        $id = $message->headers->first(self::ID_HEADER, 'svix-id')
            ?? 'msg_'.bin2hex(random_bytes(12));

        $signature = Hmac::compute(
            $id.'.'.$timestamp.'.'.$message->body,
            $this->key($secret),
            Digest::Sha256,
            Encoding::Base64,
        );

        return new Headers([
            self::ID_HEADER => $id,
            self::TIMESTAMP_HEADER => (string) $timestamp,
            self::SIGNATURE_HEADER => self::VERSION.','.$signature,
        ]);
    }

    /**
     * The raw HMAC key: base64-decoded when the secret carries the `whsec_` prefix, used
     * verbatim otherwise so a plain shared secret still works.
     */
    private function key(Secret $secret): string
    {
        if (! str_starts_with($secret->value, self::SECRET_PREFIX)) {
            return $secret->value;
        }

        $decoded = base64_decode(substr($secret->value, strlen(self::SECRET_PREFIX)), true);

        return $decoded === false ? $secret->value : $decoded;
    }

    /**
     * Pull the `v1,<base64>` entries out of the space-separated list, ignoring versions
     * this implementation does not know rather than trusting them.
     *
     * @return list<string>
     */
    private function versionedSignatures(string $header): array
    {
        $signatures = [];

        foreach (preg_split('/\s+/', trim($header)) ?: [] as $entry) {
            $parts = explode(',', $entry, 2);

            if (count($parts) !== 2 || $parts[0] !== self::VERSION) {
                continue;
            }

            if (Encoding::Base64->isWellFormed($parts[1], Digest::Sha256)) {
                $signatures[] = $parts[1];
            }
        }

        return $signatures;
    }
}
