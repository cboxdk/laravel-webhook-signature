<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\Exceptions;

use Cbox\WebhookSignature\Enums\FailureReason;
use RuntimeException;

/**
 * A delivery could not be proven authentic.
 *
 * Carries a typed {@see FailureReason} rather than only a message, because in production
 * the three interesting cases — our own misconfiguration, clock skew, and an actual bad
 * signature — need different responses, and a string comparison against an error message
 * is not a reasonable way to tell them apart.
 *
 * The message never contains the secret, the expected MAC, or the provided MAC. An
 * attacker who can read your logs should learn nothing that helps them forge one.
 */
class SignatureVerificationFailed extends RuntimeException
{
    public function __construct(
        public readonly FailureReason $reason,
        public readonly string $scheme,
    ) {
        parent::__construct(sprintf('[%s] %s', $scheme, $reason->message()));
    }

    public static function because(FailureReason $reason, string $scheme): self
    {
        return new self($reason, $scheme);
    }

    /**
     * Structured context for a log line. Deliberately contains nothing secret-derived.
     *
     * @return array{scheme: string, reason: string, configuration_fault: bool}
     */
    public function context(): array
    {
        return [
            'scheme' => $this->scheme,
            'reason' => $this->reason->value,
            'configuration_fault' => $this->reason->isConfigurationFault(),
        ];
    }
}
