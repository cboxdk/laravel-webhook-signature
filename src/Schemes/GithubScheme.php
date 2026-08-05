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
 * GitHub webhooks.
 *
 * `X-Hub-Signature-256: sha256=<lowercase hex>`, HMAC-SHA256 over the raw body with the
 * secret configured on the repository or organisation hook.
 *
 * No timestamp is bound into the signature, so this scheme has no window and reports a
 * null default tolerance. A captured GitHub delivery stays cryptographically valid
 * indefinitely; the defence available is the delivery id, which GitHub sends in
 * `X-GitHub-Delivery` and which this scheme surfaces so the replay guard can enforce
 * single use.
 *
 * The older `X-Hub-Signature` (HMAC-SHA1) is deliberately not accepted. Honouring it
 * would let a caller choose the weaker of two algorithms simply by sending the other
 * header, which is the shape of an algorithm-confusion attack.
 *
 * Verified against the worked example published in GitHub's webhook documentation
 * (see tests/Feature/PublishedVectorsTest.php).
 */
class GithubScheme extends Scheme implements SignatureScheme, SignsWebhooks
{
    public const string SIGNATURE_HEADER = 'X-Hub-Signature-256';

    public const string DELIVERY_HEADER = 'X-GitHub-Delivery';

    private const string PREFIX = 'sha256=';

    public function name(): string
    {
        return 'github';
    }

    public function defaultTolerance(): ?int
    {
        return null;
    }

    public function verify(WebhookMessage $message, SecretSet $secrets, VerificationContext $context): VerifiedWebhook
    {
        $this->requireSecrets($secrets);

        $header = $this->requireHeader($message, self::SIGNATURE_HEADER);

        if (! str_starts_with($header, self::PREFIX)) {
            $this->refuse(FailureReason::MalformedSignature);
        }

        $presented = $this->requireWellFormed(
            substr($header, strlen(self::PREFIX)),
            Encoding::Hex,
            Digest::Sha256,
        );

        $matched = Hmac::match(
            $secrets,
            fn (Secret $secret): string => Hmac::compute($message->body, $secret->value, Digest::Sha256, Encoding::Hex),
            [$presented],
        );

        if ($matched === null) {
            $this->refuse(FailureReason::SignatureMismatch);
        }

        return new VerifiedWebhook(
            scheme: $this->name(),
            body: $message->body,
            signature: $presented,
            eventId: $message->headers->get(self::DELIVERY_HEADER),
            secretId: $matched->id,
        );
    }

    public function sign(WebhookMessage $message, Secret $secret, int $timestamp): Headers
    {
        return new Headers([
            self::SIGNATURE_HEADER => self::PREFIX.Hmac::compute(
                $message->body,
                $secret->value,
                Digest::Sha256,
                Encoding::Hex,
            ),
        ]);
    }
}
