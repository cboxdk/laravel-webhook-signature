<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\ValueObjects;

use ArrayIterator;
use Countable;
use IteratorAggregate;
use Traversable;

/**
 * The set of secrets a delivery may verify against — the package's answer to secret
 * rotation.
 *
 * You cannot rotate a webhook secret atomically. The sender and the receiver are
 * different systems that deploy at different times, so there is always a window where
 * some deliveries are signed with the old secret and some with the new one. If the
 * receiver holds exactly one secret, that window drops traffic.
 *
 * So a set, not a string. Both secrets stay configured until the sender has demonstrably
 * moved (see {@see VerifiedWebhook::$secretId}), and
 * only then is the old one removed.
 *
 * @implements IteratorAggregate<int, Secret>
 */
readonly class SecretSet implements Countable, IteratorAggregate
{
    /** @var list<Secret> */
    public array $secrets;

    /**
     * @param  list<Secret>  $secrets
     */
    public function __construct(array $secrets = [])
    {
        $this->secrets = array_values(array_filter($secrets, static fn (Secret $s): bool => ! $s->isEmpty()));
    }

    public static function of(Secret|string ...$secrets): self
    {
        return new self(array_values(array_map(
            static fn (Secret|string $s): Secret => $s instanceof Secret ? $s : new Secret($s),
            $secrets,
        )));
    }

    /**
     * Read a configured value in any of the shapes an operator might reasonably write:
     * a single string, a list of strings, or a map of label => secret. Anything else
     * yields an empty set, which every scheme refuses — configuration typos fail closed
     * rather than silently accepting unsigned traffic.
     */
    public static function fromConfig(mixed $config): self
    {
        if (is_string($config)) {
            return $config === '' ? new self : self::of($config);
        }

        if (! is_array($config)) {
            return new self;
        }

        $secrets = [];

        foreach ($config as $key => $value) {
            if ($value instanceof Secret) {
                $secrets[] = $value;
            } elseif (is_string($value) && $value !== '') {
                $secrets[] = new Secret($value, is_string($key) ? $key : null);
            }
        }

        return new self($secrets);
    }

    public function isEmpty(): bool
    {
        return $this->secrets === [];
    }

    public function count(): int
    {
        return count($this->secrets);
    }

    /**
     * @return Traversable<int, Secret>
     */
    public function getIterator(): Traversable
    {
        return new ArrayIterator($this->secrets);
    }
}
