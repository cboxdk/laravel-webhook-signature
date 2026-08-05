<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\Contracts;

use Cbox\WebhookSignature\Exceptions\ConfigurationError;

/**
 * The set of known schemes.
 *
 * A registry rather than a match statement so a host can add a provider this package has
 * never heard of without waiting for a release — either in PHP via {@see self::register()}
 * or declaratively in config via the generic HMAC driver. Lookups are deny-by-default:
 * an unknown name throws instead of resolving to some default.
 */
interface SchemeRegistry
{
    public function register(SignatureScheme $scheme): void;

    /**
     * @throws ConfigurationError when no scheme is registered under this name
     */
    public function get(string $name): SignatureScheme;

    public function has(string $name): bool;

    /** @return list<string> */
    public function names(): array;
}
