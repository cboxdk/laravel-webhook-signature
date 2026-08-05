<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\Console;

use Cbox\WebhookSignature\Contracts\Clock;
use Cbox\WebhookSignature\Contracts\Webhooks;
use Cbox\WebhookSignature\Enums\FailureReason;
use Cbox\WebhookSignature\Exceptions\ConfigurationError;
use Cbox\WebhookSignature\Exceptions\SignatureVerificationFailed;
use Cbox\WebhookSignature\ValueObjects\VerificationContext;
use Cbox\WebhookSignature\ValueObjects\VerifiedWebhook;
use Cbox\WebhookSignature\ValueObjects\WebhookMessage;
use Illuminate\Console\Command;

/**
 * Explain why a delivery you actually received was refused.
 *
 *     php artisan webhook:verify github \
 *         --file=captured.json \
 *         --header='X-Hub-Signature-256: sha256=abc…'
 *
 * `webhook:sign` answers "can I produce something my endpoint accepts". This answers the
 * question you have at three in the morning, which is the other one: here is a delivery
 * the provider swears it sent correctly, and it was refused — why.
 *
 * The most useful thing it does is separate the two failures that look identical from the
 * outside. A captured delivery is, by the time you paste it into a terminal, always
 * outside its freshness window — so a naive re-run reports `stale_timestamp` and tells you
 * nothing about whether the signature itself was ever valid. When that happens this
 * re-checks with the window disabled and says so explicitly: the signature is fine and only
 * the clock is at issue, or the signature was wrong all along.
 */
class VerifyWebhookCommand extends Command
{
    protected $signature = 'webhook:verify
        {endpoint : the configured endpoint name}
        {--body= : the raw request body}
        {--file= : read the raw body from a file instead}
        {--header=* : a header, repeatable, as "Name: value"}
        {--headers= : read headers from a file, one "Name: value" per line}
        {--url= : the request URL, for schemes that sign it}
        {--at= : verify as if it were this unix timestamp}';

    protected $description = 'Verify a captured webhook delivery and explain the outcome.';

    public function handle(Webhooks $webhooks, Clock $clock): int
    {
        $endpoint = $this->argument('endpoint');
        $endpoint = is_string($endpoint) ? $endpoint : '';

        $body = $this->body();

        if ($body === null) {
            return self::FAILURE;
        }

        $url = $this->option('url');
        $message = WebhookMessage::make($body, $this->headers(), is_string($url) ? $url : '');

        $at = $this->option('at');
        $at = is_string($at) && ctype_digit($at) ? (int) $at : null;

        try {
            // With --at the delivery is evaluated at a stated instant rather than now,
            // which is the only way to check a captured one against its own window.
            $verified = $at === null
                ? $webhooks->verify($endpoint, $message)
                : $this->verifyAt($webhooks, $endpoint, $message, $at);
        } catch (ConfigurationError $e) {
            $this->components->error($e->getMessage());

            return self::FAILURE;
        } catch (SignatureVerificationFailed $failure) {
            return $this->explain($webhooks, $clock, $endpoint, $message, $failure);
        }

        $this->report($verified, 'Verified.');

        return self::SUCCESS;
    }

    /**
     * A refusal, plus whatever can be established about *why* beyond the reason code.
     */
    private function explain(
        Webhooks $webhooks,
        Clock $clock,
        string $endpoint,
        WebhookMessage $message,
        SignatureVerificationFailed $failure,
    ): int {
        $this->components->error(sprintf('Refused: %s (%s)', $failure->reason->message(), $failure->reason->value));

        // A delivery captured for debugging has always aged out by the time it reaches a
        // terminal. Re-checking without the window is what separates "the signature was
        // never valid" from "the signature is fine and this is simply old".
        if ($this->isWindowFailure($failure->reason)) {
            $timeless = $this->verifyWithoutWindow($webhooks, $endpoint, $message);

            if ($timeless instanceof VerifiedWebhook) {
                $this->newLine();
                $this->components->info('The signature itself is valid — only the freshness window rejected it.');

                if ($timeless->timestamp !== null) {
                    $drift = $clock->now() - $timeless->timestamp;
                    $this->line(sprintf(
                        '  Signed at %s, which is %s seconds ago. Re-run with --at=%d to check it at that instant.',
                        (string) $timeless->timestamp,
                        (string) $drift,
                        $timeless->timestamp,
                    ));
                    $this->line('  If a genuine delivery fails this way in production, suspect host clock drift before widening the window.');
                }

                $this->report($timeless, 'Verified with the window disabled.');

                return self::SUCCESS;
            }

            $this->newLine();
            $this->components->warn('The signature does not verify even with the window disabled — the timestamp is not the only problem.');
        }

        $this->newLine();

        foreach ($this->hints($failure->reason) as $hint) {
            $this->line('  • '.$hint);
        }

        return self::FAILURE;
    }

    /**
     * @throws SignatureVerificationFailed
     * @throws ConfigurationError
     */
    private function verifyAt(Webhooks $webhooks, string $endpoint, WebhookMessage $message, int $now): VerifiedWebhook
    {
        $configured = $webhooks->endpoint($endpoint);
        $scheme = $webhooks->scheme($configured->scheme);

        return $scheme->verify(
            $message,
            $configured->secrets,
            new VerificationContext(
                now: $now,
                toleranceSeconds: $configured->overridesTolerance ? $configured->tolerance : $scheme->defaultTolerance(),
            ),
        );
    }

    private function verifyWithoutWindow(Webhooks $webhooks, string $endpoint, WebhookMessage $message): ?VerifiedWebhook
    {
        try {
            $configured = $webhooks->endpoint($endpoint);

            return $webhooks->scheme($configured->scheme)->verify(
                $message,
                $configured->secrets,
                new VerificationContext(now: 0, toleranceSeconds: null),
            );
        } catch (SignatureVerificationFailed|ConfigurationError) {
            return null;
        }
    }

    private function isWindowFailure(FailureReason $reason): bool
    {
        return $reason === FailureReason::StaleTimestamp || $reason === FailureReason::FutureTimestamp;
    }

    /**
     * The causes worth checking, in the order they actually occur.
     *
     * @return list<string>
     */
    private function hints(FailureReason $reason): array
    {
        return match ($reason) {
            FailureReason::SignatureMismatch => [
                'Was the body modified before verification? Middleware that reparses and re-encodes JSON changes the signed bytes.',
                'Is this the right secret? Endpoint secret, API key and account token are different things at most providers.',
                'Test-mode and live-mode credentials differ — check which one signed this.',
                'For Twilio: the signature covers the request URL, so trusted proxies must be configured correctly.',
            ],
            FailureReason::NoSecretConfigured => [
                'This is a configuration fault, not a bad delivery — the endpoint has no usable secret.',
                'Check the environment variable is set, and that a cached config is not masking it (php artisan config:clear).',
            ],
            FailureReason::MissingSignature => [
                'The header this scheme reads was not present. Confirm the scheme matches the sender.',
                'Pass headers with --header="Name: value", repeated, or --headers=file.',
            ],
            FailureReason::MalformedSignature => [
                'The signature was present but not the expected shape — often hex where base64 is required, or a missing prefix.',
            ],
            FailureReason::Replayed => [
                'The replay guard has already seen this delivery. That is the guard working, not a signature problem.',
            ],
            FailureReason::MissingUrl => [
                'This scheme signs the request URL. Pass it with --url=https://…, exactly as the provider called it.',
            ],
            default => [
                'Run with --at=<unix timestamp> to evaluate the delivery at the moment it was signed.',
            ],
        };
    }

    private function report(VerifiedWebhook $verified, string $headline): void
    {
        $this->newLine();
        $this->components->info($headline);

        $this->components->twoColumnDetail('scheme', $verified->scheme);
        $this->components->twoColumnDetail('secret', $verified->secretId ?? '(unlabelled)');
        $this->components->twoColumnDetail('event id', $verified->eventId ?? '(none sent)');
        $this->components->twoColumnDetail('signed at', $verified->timestamp === null ? '(no timestamp bound)' : (string) $verified->timestamp);
    }

    /**
     * @return array<string, string>
     */
    private function headers(): array
    {
        $lines = [];

        $file = $this->option('headers');

        if (is_string($file) && $file !== '' && is_readable($file)) {
            $contents = file_get_contents($file);
            $lines = $contents === false ? [] : (preg_split('/\R/', $contents) ?: []);
        }

        $inline = $this->option('header');

        if (is_array($inline)) {
            foreach ($inline as $header) {
                if (is_string($header)) {
                    $lines[] = $header;
                }
            }
        }

        $headers = [];

        foreach ($lines as $line) {
            $pair = explode(':', trim($line), 2);

            if (count($pair) === 2 && trim($pair[0]) !== '') {
                $headers[trim($pair[0])] = trim($pair[1]);
            }
        }

        return $headers;
    }

    private function body(): ?string
    {
        $file = $this->option('file');

        if (is_string($file) && $file !== '') {
            if (! is_readable($file)) {
                $this->components->error(sprintf('Cannot read [%s].', $file));

                return null;
            }

            $contents = file_get_contents($file);

            if ($contents === false) {
                $this->components->error(sprintf('Cannot read [%s].', $file));

                return null;
            }

            return $contents;
        }

        $body = $this->option('body');

        return is_string($body) ? $body : '';
    }
}
