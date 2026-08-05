<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\ValueObjects;

use SensitiveParameter;

/**
 * One signing secret, optionally labelled.
 *
 * The label exists for rotation: when several secrets are active at once, knowing which
 * one a delivery verified against tells you whether the sender has actually moved to the
 * new secret yet — which is the signal you need before retiring the old one. It is a
 * label only; it is never sent, and never derived from the secret.
 */
readonly class Secret
{
    public function __construct(
        #[SensitiveParameter]
        public string $value,
        public ?string $id = null,
    ) {}

    /**
     * Guard against the secret being written to a log, an exception trace, or a dump.
     * `#[SensitiveParameter]` covers stack traces; this covers everything else.
     */
    public function __toString(): string
    {
        return '[redacted]';
    }

    /**
     * @return array<string, string>
     */
    public function __debugInfo(): array
    {
        return ['id' => $this->id ?? '(unlabelled)', 'value' => '[redacted]'];
    }

    public function isEmpty(): bool
    {
        return $this->value === '';
    }
}
