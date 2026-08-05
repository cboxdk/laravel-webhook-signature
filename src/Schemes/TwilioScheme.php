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
 * Twilio request validation.
 *
 * The odd one out, and the reason {@see WebhookMessage} carries a URL and form
 * parameters at all: Twilio does not sign the body. It signs the full request URL with
 * every POST parameter appended as `key.value`, sorted by key, then HMAC-SHA1 with the
 * account auth token, base64 encoded, in `X-Twilio-Signature`.
 *
 * Two consequences worth knowing before deploying this.
 *
 * The URL must be exactly the one Twilio called, including scheme, port and query
 * string. Behind a proxy or load balancer, `$request->fullUrl()` reflects what the app
 * server saw, not what Twilio dialled — so Laravel's trusted-proxy configuration must be
 * correct or every signature will fail. This is the usual cause of a Twilio verifier that
 * works locally and fails in production.
 *
 * The digest is SHA-1 because that is what Twilio specifies. HMAC-SHA1 has no known
 * practical break, but it is not a choice this package would make; it is dictated by the
 * wire format.
 *
 * Twilio's JSON-body webhooks additionally carry a `bodySHA256` query parameter that must
 * be checked separately. That variant is out of scope here and is not silently treated as
 * verified — this scheme covers the form-encoded request validation Twilio documents.
 *
 * Verified against the worked example published in Twilio's security documentation (see
 * tests/Feature/PublishedVectorsTest.php).
 */
class TwilioScheme extends Scheme implements SignatureScheme, SignsWebhooks
{
    public const string SIGNATURE_HEADER = 'X-Twilio-Signature';

    public function name(): string
    {
        return 'twilio';
    }

    public function defaultTolerance(): ?int
    {
        return null;
    }

    public function verify(WebhookMessage $message, SecretSet $secrets, VerificationContext $context): VerifiedWebhook
    {
        $this->requireSecrets($secrets);

        if ($message->url === '') {
            $this->refuse(FailureReason::MissingUrl);
        }

        $presented = $this->requireWellFormed(
            $this->requireHeader($message, self::SIGNATURE_HEADER),
            Encoding::Base64,
            Digest::Sha1,
        );

        $signed = $this->canonicalize($message);

        $matched = Hmac::match(
            $secrets,
            fn (Secret $secret): string => Hmac::compute($signed, $secret->value, Digest::Sha1, Encoding::Base64),
            [$presented],
        );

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

    public function sign(WebhookMessage $message, Secret $secret, int $timestamp): Headers
    {
        return new Headers([
            self::SIGNATURE_HEADER => Hmac::compute(
                $this->canonicalize($message),
                $secret->value,
                Digest::Sha1,
                Encoding::Base64,
            ),
        ]);
    }

    /**
     * The full URL followed by each POST parameter as `key` immediately followed by
     * `value`, with keys in byte order and no delimiters anywhere.
     *
     * `SORT_STRING` is explicit because PHP's default sort would compare numeric-looking
     * keys numerically, giving a different order than the byte-wise sort Twilio performs.
     */
    private function canonicalize(WebhookMessage $message): string
    {
        $parameters = $message->formParameters;
        ksort($parameters, SORT_STRING);

        $data = $message->url;

        foreach ($parameters as $key => $value) {
            $data .= $key.$value;
        }

        return $data;
    }
}
