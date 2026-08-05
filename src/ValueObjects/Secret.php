<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\ValueObjects;

use JsonSerializable;
use LogicException;
use SensitiveParameter;

/**
 * One signing secret, optionally labelled.
 *
 * The label exists for rotation: when several secrets are active at once, knowing which
 * one a delivery verified against tells you whether the sender has actually moved to the
 * new secret yet — which is the signal you need before retiring the old one. It is a
 * label only; it is never sent, and never derived from the secret.
 *
 * ## Keeping the value out of everything that is not verification
 *
 * A secret leaks by being *incidentally* included somewhere, not by being deliberately
 * printed. An endpoint ends up in a structured log line, a value object is closed over by
 * a queued job, a debug dump reaches an error tracker. Each of those reaches the object
 * through a different mechanism, so each is closed separately:
 *
 * - `#[SensitiveParameter]` keeps the value out of stack traces.
 * - `__toString()` and `__debugInfo()` cover casts, `print_r` and `var_dump`.
 * - `JsonSerializable` covers `json_encode`, which is what a JSON log formatter, an API
 *   response and most queue payload inspection all end up calling.
 * - `__serialize()` refuses outright, because a secret that survives `serialize()` is a
 *   secret sitting in Redis or a database — see below.
 *
 * The one hole left is `var_export()`, which reads properties directly and cannot be
 * intercepted by any magic method. It is used by `config:cache`, which operates on the raw
 * config array of strings rather than on these objects, so it does not arise in practice —
 * but it is a hole, and it is stated rather than glossed over.
 */
readonly class Secret implements JsonSerializable
{
    public function __construct(
        #[SensitiveParameter]
        public string $value,
        public ?string $id = null,
    ) {}

    public function __toString(): string
    {
        return '[redacted]';
    }

    /**
     * @return array<string, string>
     */
    public function __debugInfo(): array
    {
        return $this->redacted();
    }

    /**
     * @return array<string, string>
     */
    public function jsonSerialize(): array
    {
        return $this->redacted();
    }

    /**
     * Refuse to be serialized, loudly.
     *
     * The alternative — serializing a redacted copy — would produce a `Secret` that looks
     * usable and silently verifies nothing, turning a storage mistake into a mysterious
     * outage later. Throwing puts the error at the line that made it.
     *
     * If you hit this, something is putting configuration into a queue payload, a cache
     * entry or a session. Pass the endpoint *name* instead and resolve the secret where it
     * is used; that is what named endpoints are for.
     *
     * @return array<string, mixed>
     */
    public function __serialize(): array
    {
        throw new LogicException(
            'A webhook signing secret must not be serialized — it would be written to whatever store '
            .'the serialized value lands in. Pass the endpoint name and resolve the secret at the point of use.'
        );
    }

    public function isEmpty(): bool
    {
        return $this->value === '';
    }

    /**
     * @return array<string, string>
     */
    private function redacted(): array
    {
        return ['id' => $this->id ?? '(unlabelled)', 'value' => '[redacted]'];
    }
}
