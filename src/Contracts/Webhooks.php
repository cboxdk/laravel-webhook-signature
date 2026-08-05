<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\Contracts;

use Cbox\WebhookSignature\Exceptions\ConfigurationError;
use Cbox\WebhookSignature\Exceptions\SignatureVerificationFailed;
use Cbox\WebhookSignature\ValueObjects\Headers;
use Cbox\WebhookSignature\ValueObjects\VerifiedWebhook;
use Cbox\WebhookSignature\ValueObjects\WebhookMessage;

/**
 * The package's front door: named endpoints, each binding a scheme to its secrets and
 * its window.
 *
 * The indirection is what keeps secrets out of application code. A controller or test
 * names an endpoint — `github`, `stripe-live` — and never handles the secret itself, so
 * rotating one is a config change rather than a code change, and a secret cannot end up
 * in a diff.
 */
interface Webhooks
{
    /**
     * @throws SignatureVerificationFailed when the delivery is not provably authentic
     * @throws ConfigurationError when the endpoint is unknown or misconfigured
     */
    public function verify(string $endpoint, WebhookMessage $message): VerifiedWebhook;

    /**
     * Sign an outbound message with the endpoint's first configured secret — the newest
     * during a rotation, so outbound traffic moves to the new secret while inbound still
     * accepts both.
     *
     * @throws ConfigurationError when the endpoint is unknown or its scheme cannot sign
     */
    public function sign(string $endpoint, WebhookMessage|string $message, ?int $timestamp = null): Headers;

    /**
     * @throws ConfigurationError when no such scheme is registered
     */
    public function scheme(string $name): SignatureScheme;

    /** Register an extra scheme at runtime, from a host's service provider or a test. */
    public function extend(SignatureScheme $scheme): void;
}
