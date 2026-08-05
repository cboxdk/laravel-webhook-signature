<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\Schemes;

use Cbox\WebhookSignature\Contracts\SignatureScheme;
use Cbox\WebhookSignature\Contracts\SignsWebhooks;
use Cbox\WebhookSignature\Enums\Digest;
use Cbox\WebhookSignature\Enums\Encoding;
use Cbox\WebhookSignature\Enums\FailureReason;
use Cbox\WebhookSignature\Exceptions\ConfigurationError;
use Cbox\WebhookSignature\Support\Hmac;
use Cbox\WebhookSignature\Support\Timestamp;
use Cbox\WebhookSignature\ValueObjects\Headers;
use Cbox\WebhookSignature\ValueObjects\Secret;
use Cbox\WebhookSignature\ValueObjects\SecretSet;
use Cbox\WebhookSignature\ValueObjects\VerificationContext;
use Cbox\WebhookSignature\ValueObjects\VerifiedWebhook;
use Cbox\WebhookSignature\ValueObjects\WebhookMessage;

/**
 * A scheme you describe in configuration instead of in code.
 *
 * Most providers do the same three things in a slightly different order: pick a header,
 * decide what goes into the signed string, pick a digest and an encoding. This driver
 * takes those as parameters, so integrating a provider this package has never heard of is
 * a config entry rather than a pull request and a release wait.
 *
 * The signed string is a template over `{body}`, `{timestamp}` and `{id}`. Anything not
 * expressible that way — Twilio's sorted parameters, Mailgun's in-body signature — needs
 * a real class, which is exactly why those two have one.
 *
 * Note that a template without `{timestamp}` means the provider binds no time into the
 * signature, so the scheme reports no default tolerance rather than implying a replay
 * window it cannot enforce.
 */
class HmacScheme extends Scheme implements SignatureScheme, SignsWebhooks
{
    /**
     * @param  string  $template  signed-string template over {body}, {timestamp} and {id}
     * @param  string  $prefix  literal prefix carried on the wire before the signature (e.g. "sha256=")
     */
    public function __construct(
        private readonly string $name,
        private readonly string $signatureHeader,
        private readonly string $template = '{body}',
        private readonly Digest $digest = Digest::Sha256,
        private readonly Encoding $encoding = Encoding::Hex,
        private readonly string $prefix = '',
        private readonly ?string $timestampHeader = null,
        private readonly ?string $idHeader = null,
        private readonly ?int $tolerance = 300,
    ) {}

    /**
     * Build from a config array, refusing anything it cannot honour exactly.
     *
     * A silently-ignored key here would be a security bug: an operator who misspells
     * `digest` and gets SHA-256 by default believes they configured SHA-512, and the
     * mismatch surfaces as unexplained rejections rather than as the typo it is.
     *
     * @param  array<string, mixed>  $definition
     *
     * @throws ConfigurationError
     */
    public static function fromConfig(string $name, array $definition): self
    {
        $header = $definition['header'] ?? null;

        if (! is_string($header) || $header === '') {
            throw ConfigurationError::invalidSchemeDefinition($name, 'a non-empty "header" is required.');
        }

        $template = $definition['payload'] ?? '{body}';

        if (! is_string($template) || ! str_contains($template, '{body}')) {
            throw ConfigurationError::invalidSchemeDefinition($name, '"payload" must be a template containing {body}.');
        }

        $digest = self::enum(Digest::class, $definition['digest'] ?? 'sha256', $name, 'digest');
        $encoding = self::enum(Encoding::class, $definition['encoding'] ?? 'hex', $name, 'encoding');

        $timestampHeader = self::optionalString($definition['timestamp_header'] ?? null, $name, 'timestamp_header');
        $idHeader = self::optionalString($definition['id_header'] ?? null, $name, 'id_header');
        $prefix = $definition['prefix'] ?? '';

        if (! is_string($prefix)) {
            throw ConfigurationError::invalidSchemeDefinition($name, '"prefix" must be a string.');
        }

        if (str_contains($template, '{timestamp}') && $timestampHeader === null) {
            throw ConfigurationError::invalidSchemeDefinition(
                $name,
                'the payload template binds {timestamp}, so "timestamp_header" must say where to read it.',
            );
        }

        if (str_contains($template, '{id}') && $idHeader === null) {
            throw ConfigurationError::invalidSchemeDefinition(
                $name,
                'the payload template binds {id}, so "id_header" must say where to read it.',
            );
        }

        // array_key_exists rather than ??, so an explicit null keeps its meaning: "this
        // provider signs a timestamp but we do not want a window" is a different
        // statement from "we did not configure one".
        $tolerance = array_key_exists('tolerance', $definition) ? $definition['tolerance'] : 300;

        if ($tolerance !== null && ! is_int($tolerance)) {
            throw ConfigurationError::invalidSchemeDefinition($name, '"tolerance" must be an integer number of seconds, or null.');
        }

        return new self(
            name: $name,
            signatureHeader: $header,
            template: $template,
            digest: $digest,
            encoding: $encoding,
            prefix: $prefix,
            timestampHeader: $timestampHeader,
            idHeader: $idHeader,
            // A template with no timestamp in it cannot support a window, whatever the
            // operator wrote — saying otherwise would advertise a defence that is absent.
            tolerance: str_contains($template, '{timestamp}') ? $tolerance : null,
        );
    }

    public function name(): string
    {
        return $this->name;
    }

    public function defaultTolerance(): ?int
    {
        return $this->tolerance;
    }

    public function verify(WebhookMessage $message, SecretSet $secrets, VerificationContext $context): VerifiedWebhook
    {
        $this->requireSecrets($secrets);

        $header = $this->requireHeader($message, $this->signatureHeader);

        if ($this->prefix !== '') {
            if (! str_starts_with($header, $this->prefix)) {
                $this->refuse(FailureReason::MalformedSignature);
            }

            $header = substr($header, strlen($this->prefix));
        }

        $presented = $this->requireWellFormed($header, $this->encoding, $this->digest);

        $timestamp = null;

        if (str_contains($this->template, '{timestamp}')) {
            $timestamp = Timestamp::parse(
                $this->timestampHeader === null ? null : $message->headers->get($this->timestampHeader),
                $this->name(),
            );
            Timestamp::guardWindow($timestamp, $context, $this->name());
        }

        $id = $this->idHeader === null ? null : $message->headers->get($this->idHeader);

        if (str_contains($this->template, '{id}') && ($id === null || $id === '')) {
            $this->refuse(FailureReason::MalformedSignature);
        }

        $signed = $this->render($message->body, $timestamp, $id);

        $matched = Hmac::match(
            $secrets,
            fn (Secret $secret): string => Hmac::compute($signed, $secret->value, $this->digest, $this->encoding),
            [$presented],
        );

        if ($matched === null) {
            $this->refuse(FailureReason::SignatureMismatch);
        }

        return new VerifiedWebhook(
            scheme: $this->name(),
            body: $message->body,
            timestamp: $timestamp,
            signature: $presented,
            eventId: $id,
            secretId: $matched->id,
        );
    }

    public function sign(WebhookMessage $message, Secret $secret, int $timestamp): Headers
    {
        $id = $this->idHeader === null ? null : $message->headers->get($this->idHeader);

        $signature = Hmac::compute(
            $this->render($message->body, $timestamp, $id),
            $secret->value,
            $this->digest,
            $this->encoding,
        );

        $headers = [$this->signatureHeader => $this->prefix.$signature];

        if ($this->timestampHeader !== null) {
            $headers[$this->timestampHeader] = (string) $timestamp;
        }

        return new Headers($headers);
    }

    private function render(string $body, ?int $timestamp, ?string $id): string
    {
        return strtr($this->template, [
            '{body}' => $body,
            '{timestamp}' => (string) ($timestamp ?? ''),
            '{id}' => $id ?? '',
        ]);
    }

    /**
     * @template T of Digest|Encoding
     *
     * @param  class-string<T>  $enum
     * @return T
     *
     * @throws ConfigurationError
     */
    private static function enum(string $enum, mixed $value, string $name, string $key): Digest|Encoding
    {
        $resolved = is_string($value) ? $enum::tryFrom($value) : null;

        if ($resolved === null) {
            throw ConfigurationError::invalidSchemeDefinition($name, sprintf(
                '"%s" must be one of: %s.',
                $key,
                implode(', ', array_map(static fn (Digest|Encoding $c): string => $c->value, $enum::cases())),
            ));
        }

        return $resolved;
    }

    /**
     * @throws ConfigurationError
     */
    private static function optionalString(mixed $value, string $name, string $key): ?string
    {
        if ($value === null) {
            return null;
        }

        if (! is_string($value) || $value === '') {
            throw ConfigurationError::invalidSchemeDefinition($name, sprintf('"%s" must be a non-empty string when set.', $key));
        }

        return $value;
    }
}
