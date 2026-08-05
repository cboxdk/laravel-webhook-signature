<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\Registry;

use Cbox\WebhookSignature\Contracts\SchemeRegistry;
use Cbox\WebhookSignature\Contracts\SignatureScheme;
use Cbox\WebhookSignature\Exceptions\ConfigurationError;

/**
 * An in-memory registry of schemes, keyed by name.
 *
 * Registration is last-write-wins so a host can replace a bundled scheme with its own —
 * useful when a provider changes its convention before this package catches up, and the
 * alternative would be forking. Lookups never fall back: an unknown name throws, because
 * quietly verifying traffic under the wrong scheme is worse than an outage.
 */
class DefaultSchemeRegistry implements SchemeRegistry
{
    /** @var array<string, SignatureScheme> */
    private array $schemes = [];

    /**
     * @param  iterable<SignatureScheme>  $schemes
     */
    public function __construct(iterable $schemes = [])
    {
        foreach ($schemes as $scheme) {
            $this->register($scheme);
        }
    }

    public function register(SignatureScheme $scheme): void
    {
        $this->schemes[$scheme->name()] = $scheme;
    }

    public function get(string $name): SignatureScheme
    {
        return $this->schemes[$name] ?? throw ConfigurationError::unknownScheme($name, $this->names());
    }

    public function has(string $name): bool
    {
        return isset($this->schemes[$name]);
    }

    /**
     * @return list<string>
     */
    public function names(): array
    {
        $names = array_keys($this->schemes);
        sort($names);

        return $names;
    }
}
