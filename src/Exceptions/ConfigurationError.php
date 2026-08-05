<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\Exceptions;

use InvalidArgumentException;

/**
 * The package was asked to use a scheme or endpoint that was never registered.
 *
 * Distinct from {@see SignatureVerificationFailed}: this is never the remote caller's
 * fault, so it must not be answered with a 401. Deny-by-default means an unknown name is
 * refused loudly at the point of use rather than silently falling back to some default
 * scheme — a fallback here would verify real traffic against the wrong algorithm.
 */
class ConfigurationError extends InvalidArgumentException
{
    /**
     * @param  list<string>  $known
     */
    public static function unknownScheme(string $name, array $known): self
    {
        return new self(sprintf(
            'Unknown webhook signature scheme [%s]. Registered schemes: %s.',
            $name,
            $known === [] ? '(none)' : implode(', ', $known),
        ));
    }

    /**
     * @param  list<string>  $known
     */
    public static function unknownEndpoint(string $name, array $known): self
    {
        return new self(sprintf(
            'Unknown webhook endpoint [%s]. Configure it under webhook-signature.endpoints. Configured endpoints: %s.',
            $name,
            $known === [] ? '(none)' : implode(', ', $known),
        ));
    }

    public static function endpointMissingScheme(string $endpoint): self
    {
        return new self(sprintf(
            'Webhook endpoint [%s] does not name a scheme. Set webhook-signature.endpoints.%s.scheme.',
            $endpoint,
            $endpoint,
        ));
    }

    public static function schemeCannotSign(string $scheme): self
    {
        return new self(sprintf(
            'The [%s] scheme is verify-only: the provider carries its signature somewhere this package does not synthesise (see the scheme docs).',
            $scheme,
        ));
    }

    public static function invalidSchemeDefinition(string $name, string $problem): self
    {
        return new self(sprintf('Invalid definition for webhook scheme [%s]: %s', $name, $problem));
    }
}
