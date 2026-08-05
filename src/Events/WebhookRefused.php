<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\Events;

use Cbox\WebhookSignature\Enums\FailureReason;
use Cbox\WebhookSignature\Exceptions\SignatureVerificationFailed;

/**
 * A delivery was refused, and why.
 *
 * This is the one worth listening to. A refusal is either an operator error, a clock
 * problem, or an attack, and the three want different responses — but by the time the
 * middleware has returned its 401 the information is gone unless something recorded it.
 *
 * A listener can page on {@see FailureReason::NoSecretConfigured} (every genuine delivery
 * is now being dropped), alert on a rate of {@see FailureReason::SignatureMismatch}, and
 * treat a burst of {@see FailureReason::StaleTimestamp} as the clock-drift symptom it
 * usually is.
 *
 * Nothing here is secret-derived, so it is safe to forward anywhere.
 */
readonly class WebhookRefused
{
    public function __construct(
        public string $endpoint,
        public string $scheme,
        public FailureReason $reason,
    ) {}

    public static function from(string $endpoint, SignatureVerificationFailed $failure): self
    {
        return new self($endpoint, $failure->scheme, $failure->reason);
    }

    /**
     * Whether this refusal is our own fault rather than the caller's — the distinction
     * that decides whether it deserves a page or a counter.
     */
    public function isConfigurationFault(): bool
    {
        return $this->reason->isConfigurationFault();
    }
}
