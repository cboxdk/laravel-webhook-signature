<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\ValueObjects;

use Cbox\WebhookSignature\Exceptions\ConfigurationError;

/**
 * A configured receiving endpoint: which scheme to verify with, which secrets are
 * currently valid, and how strictly to apply the window.
 *
 * Endpoints rather than "the Stripe secret" because one application routinely terminates
 * several: live and test Stripe keys, two GitHub organisations, a partner sending under
 * the generic HMAC driver. Each needs its own secrets and its own rotation timeline.
 */
readonly class Endpoint
{
    /**
     * @param  bool  $overridesTolerance  distinguishes "no tolerance configured, inherit the scheme's" from an explicit null meaning "no window"
     */
    public function __construct(
        public string $name,
        public string $scheme,
        public SecretSet $secrets,
        public ?int $tolerance = null,
        public bool $overridesTolerance = false,
        public ?bool $replay = null,
    ) {}

    /**
     * @param  array<string, mixed>  $config
     *
     * @throws ConfigurationError
     */
    public static function fromConfig(string $name, array $config): self
    {
        $scheme = $config['scheme'] ?? null;

        if (! is_string($scheme) || $scheme === '') {
            throw ConfigurationError::endpointMissingScheme($name);
        }

        $tolerance = $config['tolerance'] ?? null;

        if ($tolerance !== null && ! is_int($tolerance)) {
            throw ConfigurationError::invalidSchemeDefinition($name, '"tolerance" must be an integer number of seconds, or null.');
        }

        $replay = $config['replay'] ?? null;

        if ($replay !== null && ! is_bool($replay)) {
            throw ConfigurationError::invalidSchemeDefinition($name, '"replay" must be true, false, or absent.');
        }

        return new self(
            name: $name,
            scheme: $scheme,
            secrets: SecretSet::fromConfig($config['secrets'] ?? $config['secret'] ?? null),
            tolerance: $tolerance,
            overridesTolerance: array_key_exists('tolerance', $config),
            replay: $replay,
        );
    }

    /**
     * The secret to sign outbound messages with: the first configured.
     *
     * During a rotation the new secret is listed first, so outbound traffic moves to it
     * immediately while inbound verification still accepts both — which is the order that
     * lets the far side catch up without dropping deliveries.
     */
    public function signingSecret(): ?Secret
    {
        return $this->secrets->secrets[0] ?? null;
    }
}
