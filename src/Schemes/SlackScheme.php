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
 * Slack request signing.
 *
 * `X-Slack-Signature: v0=<hex>`, HMAC-SHA256 over `"v0:{timestamp}:{body}"`, with the
 * timestamp repeated in `X-Slack-Request-Timestamp`. The `v0:` prefix inside the signed
 * string is Slack's version marker and is part of the signed bytes, not decoration.
 *
 * Note that the body here is form-encoded, not JSON, for most Slack events — another
 * reason the raw body must survive to this point untouched, since re-encoding a parsed
 * form body reorders and re-escapes it.
 *
 * Verified against the worked example published in Slack's request-signing
 * documentation (see tests/Feature/PublishedVectorsTest.php).
 */
class SlackScheme extends Scheme implements SignatureScheme, SignsWebhooks
{
    public const string SIGNATURE_HEADER = 'X-Slack-Signature';

    public const string TIMESTAMP_HEADER = 'X-Slack-Request-Timestamp';

    private const string VERSION = 'v0';

    public function name(): string
    {
        return 'slack';
    }

    public function defaultTolerance(): ?int
    {
        return 300;
    }

    public function verify(WebhookMessage $message, SecretSet $secrets, VerificationContext $context): VerifiedWebhook
    {
        $this->requireSecrets($secrets);

        $header = $this->requireHeader($message, self::SIGNATURE_HEADER);

        if (! str_starts_with($header, self::VERSION.'=')) {
            $this->refuse(FailureReason::UnsupportedVersion);
        }

        $presented = $this->requireWellFormed(
            substr($header, strlen(self::VERSION) + 1),
            Encoding::Hex,
            Digest::Sha256,
        );

        $timestamp = Timestamp::parse($message->headers->get(self::TIMESTAMP_HEADER), $this->name());
        Timestamp::guardWindow($timestamp, $context, $this->name());

        $signed = self::VERSION.':'.$timestamp.':'.$message->body;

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
            secretId: $matched->id,
        );
    }

    public function sign(WebhookMessage $message, Secret $secret, int $timestamp): Headers
    {
        $signature = Hmac::compute(
            self::VERSION.':'.$timestamp.':'.$message->body,
            $secret->value,
            Digest::Sha256,
            Encoding::Hex,
        );

        return new Headers([
            self::TIMESTAMP_HEADER => (string) $timestamp,
            self::SIGNATURE_HEADER => self::VERSION.'='.$signature,
        ]);
    }
}
