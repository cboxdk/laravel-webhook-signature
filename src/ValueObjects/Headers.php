<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\ValueObjects;

use Countable;

/**
 * A header bag that looks up case-insensitively but preserves the casing it was given.
 *
 * Both halves matter. HTTP header names are case-insensitive (RFC 9110 §5.1) and
 * providers are not consistent about them — the Standard Webhooks spec writes
 * `webhook-signature`, GitHub documents `X-Hub-Signature-256`, and proxies rewrite casing
 * in transit — so reading one with the wrong case is a silent verification failure. But
 * when this bag carries headers *out*, the casing a provider documents is what belongs on
 * the wire and in the copy-pasteable curl command, so the original spelling is kept.
 */
readonly class Headers implements Countable
{
    /** @var array<string, string> name as given => value */
    private array $headers;

    /** @var array<string, string> lowercased name => name as given */
    private array $index;

    /**
     * @param  array<string, string|list<string|null>|null>  $headers
     */
    public function __construct(array $headers = [])
    {
        $values = [];
        $index = [];

        foreach ($headers as $name => $value) {
            $value = is_array($value) ? ($value[0] ?? null) : $value;

            if ($value === null) {
                continue;
            }

            $name = trim($name);
            $values[$name] = $value;
            $index[strtolower($name)] = $name;
        }

        $this->headers = $values;
        $this->index = $index;
    }

    public function get(string $name): ?string
    {
        $original = $this->index[strtolower(trim($name))] ?? null;

        return $original === null ? null : $this->headers[$original];
    }

    /**
     * The first of several candidate names that carries a value. Providers alias their
     * own headers — Standard Webhooks accepts both `webhook-*` and the older `svix-*` —
     * so a scheme states the set it accepts rather than guessing one.
     */
    public function first(string ...$names): ?string
    {
        foreach ($names as $name) {
            $value = $this->get($name);

            if ($value !== null && $value !== '') {
                return $value;
            }
        }

        return null;
    }

    public function has(string $name): bool
    {
        $value = $this->get($name);

        return $value !== null && $value !== '';
    }

    /** @return array<string, string> */
    public function all(): array
    {
        return $this->headers;
    }

    /**
     * @param  array<string, string>  $headers
     */
    public function merge(array $headers): self
    {
        return new self([...$this->headers, ...$headers]);
    }

    public function count(): int
    {
        return count($this->headers);
    }
}
