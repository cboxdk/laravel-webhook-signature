<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature;

use Cbox\WebhookSignature\Contracts\Clock;
use Cbox\WebhookSignature\Contracts\ReplayGuard;
use Cbox\WebhookSignature\Contracts\SchemeRegistry;
use Cbox\WebhookSignature\Contracts\SignatureScheme;
use Cbox\WebhookSignature\Contracts\SignsWebhooks;
use Cbox\WebhookSignature\Contracts\Webhooks;
use Cbox\WebhookSignature\Enums\FailureReason;
use Cbox\WebhookSignature\Events\WebhookRefused;
use Cbox\WebhookSignature\Events\WebhookVerified;
use Cbox\WebhookSignature\Exceptions\ConfigurationError;
use Cbox\WebhookSignature\Exceptions\SignatureVerificationFailed;
use Cbox\WebhookSignature\Support\ConfigArray;
use Cbox\WebhookSignature\ValueObjects\Endpoint;
use Cbox\WebhookSignature\ValueObjects\Headers;
use Cbox\WebhookSignature\ValueObjects\VerificationContext;
use Cbox\WebhookSignature\ValueObjects\VerifiedWebhook;
use Cbox\WebhookSignature\ValueObjects\WebhookMessage;
use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Contracts\Events\Dispatcher;

/**
 * Ties the configured endpoints to the registered schemes.
 *
 * The scheme classes are pure: bytes in, verdict out, no configuration and no clock. This
 * class supplies everything ambient — which secrets are live, what "now" is, whether
 * single-use enforcement is on — so the cryptographic code stays trivially testable and
 * the policy lives in one auditable place.
 *
 * Configuration is read per call rather than captured at construction. That is what lets
 * a test add an endpoint, and an operator's runtime config change take effect, without
 * rebuilding the container.
 */
class WebhookSignatureManager implements Webhooks
{
    public const string CONFIG_KEY = 'webhook-signature';

    public function __construct(
        private readonly SchemeRegistry $schemes,
        private readonly Clock $clock,
        private readonly ReplayGuard $replayGuard,
        private readonly Config $config,
        private readonly Dispatcher $events,
    ) {}

    public function verify(string $endpoint, WebhookMessage $message): VerifiedWebhook
    {
        $configured = $this->endpoint($endpoint);
        $scheme = $this->scheme($configured->scheme);

        // Both outcomes are announced. A refusal is either an operator error, a clock
        // problem or an attack, and by the time the middleware has returned its 401 that
        // distinction is gone unless something recorded it.
        try {
            $verified = $scheme->verify(
                $message,
                $configured->secrets,
                new VerificationContext(
                    now: $this->clock->now(),
                    toleranceSeconds: $this->tolerance($configured, $scheme),
                ),
            );

            $this->guardReplay($configured, $verified);
        } catch (SignatureVerificationFailed $failure) {
            $this->events->dispatch(WebhookRefused::from($endpoint, $failure));

            throw $failure;
        }

        $this->events->dispatch(new WebhookVerified($endpoint, $verified));

        return $verified;
    }

    public function sign(string $endpoint, WebhookMessage|string $message, ?int $timestamp = null): Headers
    {
        $configured = $this->endpoint($endpoint);
        $scheme = $this->scheme($configured->scheme);

        if (! $scheme instanceof SignsWebhooks) {
            throw ConfigurationError::schemeCannotSign($scheme->name());
        }

        $secret = $configured->signingSecret();

        if ($secret === null) {
            throw ConfigurationError::invalidSchemeDefinition(
                $endpoint,
                'no secret is configured, so there is nothing to sign with.',
            );
        }

        return $scheme->sign(
            is_string($message) ? WebhookMessage::make($message) : $message,
            $secret,
            $timestamp ?? $this->clock->now(),
        );
    }

    public function scheme(string $name): SignatureScheme
    {
        return $this->schemes->get($name);
    }

    public function extend(SignatureScheme $scheme): void
    {
        $this->schemes->register($scheme);
    }

    /**
     * @throws ConfigurationError
     */
    public function endpoint(string $name): Endpoint
    {
        $config = $this->endpoints()[$name] ?? null;

        if ($config === null) {
            throw ConfigurationError::unknownEndpoint($name, $this->endpointNames());
        }

        return Endpoint::fromConfig($name, $config);
    }

    /** @return list<string> */
    public function endpointNames(): array
    {
        $names = array_keys($this->endpoints());
        sort($names);

        return $names;
    }

    /**
     * @return array<string, array<string, mixed>>
     */
    private function endpoints(): array
    {
        return ConfigArray::mapOfMaps($this->config->get(self::CONFIG_KEY.'.endpoints', []));
    }

    /**
     * The endpoint's explicit window if it set one, otherwise the scheme's own default.
     *
     * Note the asymmetry: an endpoint may widen or disable a window, but a scheme that
     * binds no timestamp cannot gain one from configuration — there is nothing signed to
     * check it against.
     */
    private function tolerance(Endpoint $endpoint, SignatureScheme $scheme): ?int
    {
        return $endpoint->overridesTolerance ? $endpoint->tolerance : $scheme->defaultTolerance();
    }

    /**
     * @throws SignatureVerificationFailed
     */
    private function guardReplay(Endpoint $endpoint, VerifiedWebhook $verified): void
    {
        if ($this->config->get(self::CONFIG_KEY.'.replay.enabled', false) !== true) {
            return;
        }

        // An endpoint may opt out — a provider that legitimately redelivers the same
        // event id, for instance — but it cannot opt in past the master switch, because
        // the switch is what asserts the store is shared.
        if ($endpoint->replay === false) {
            return;
        }

        $ttl = $this->config->get(self::CONFIG_KEY.'.replay.ttl', 3600);
        $ttl = is_int($ttl) ? $ttl : 3600;

        if (! $this->replayGuard->firstSeen($endpoint->name.':'.$verified->replayKey(), $ttl)) {
            throw SignatureVerificationFailed::because(FailureReason::Replayed, $verified->scheme);
        }
    }
}
