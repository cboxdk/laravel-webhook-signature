<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\Console;

use Cbox\WebhookSignature\Contracts\Webhooks;
use Cbox\WebhookSignature\Exceptions\ConfigurationError;
use Cbox\WebhookSignature\ValueObjects\WebhookMessage;
use Illuminate\Console\Command;

/**
 * Produce the headers for a signed request, so a local endpoint can be exercised without
 * waiting for a real delivery.
 *
 *     php artisan webhook:sign github --body='{"action":"opened"}'
 *     php artisan webhook:sign stripe --file=tests/fixtures/invoice.json --curl
 *
 * The point is that this uses the same signing code the sender uses, so a request built
 * from its output is byte-identical in the ways that matter. Hand-rolling a curl command
 * with a signature you computed separately tests your ability to compute a signature, not
 * your endpoint.
 */
class SignWebhookCommand extends Command
{
    protected $signature = 'webhook:sign
        {endpoint : the configured endpoint name}
        {--body= : the raw request body}
        {--file= : read the body from a file instead}
        {--url= : the request URL, for schemes that sign it}
        {--timestamp= : unix timestamp to sign at, defaults to now}
        {--curl : print a ready-to-run curl command instead of the headers}';

    protected $description = 'Sign a payload with a configured endpoint\'s secret and print the resulting headers.';

    public function handle(Webhooks $webhooks): int
    {
        $endpoint = $this->argument('endpoint');
        $endpoint = is_string($endpoint) ? $endpoint : '';

        $body = $this->body();

        if ($body === null) {
            return self::FAILURE;
        }

        $url = $this->option('url');
        $url = is_string($url) ? $url : '';

        $timestamp = $this->option('timestamp');
        $timestamp = is_string($timestamp) && ctype_digit($timestamp) ? (int) $timestamp : null;

        try {
            $headers = $webhooks->sign($endpoint, WebhookMessage::make($body, [], $url), $timestamp);
        } catch (ConfigurationError $e) {
            $this->components->error($e->getMessage());

            return self::FAILURE;
        }

        if ($this->option('curl')) {
            $this->line($this->curl($url === '' ? 'http://localhost/webhooks/'.$endpoint : $url, $headers->all(), $body));

            return self::SUCCESS;
        }

        foreach ($headers->all() as $name => $value) {
            $this->line($name.': '.$value);
        }

        return self::SUCCESS;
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

    /**
     * @param  array<string, string>  $headers
     */
    private function curl(string $url, array $headers, string $body): string
    {
        $parts = ['curl -X POST '.escapeshellarg($url)];

        foreach ($headers as $name => $value) {
            $parts[] = '  -H '.escapeshellarg($name.': '.$value);
        }

        $parts[] = '  -H '.escapeshellarg('Content-Type: application/json');
        $parts[] = '  -d '.escapeshellarg($body);

        return implode(" \\\n", $parts);
    }
}
