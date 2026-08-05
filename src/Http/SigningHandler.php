<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\Http;

use Cbox\WebhookSignature\Contracts\Webhooks;
use Cbox\WebhookSignature\ValueObjects\Headers;
use Cbox\WebhookSignature\ValueObjects\WebhookMessage;
use GuzzleHttp\Promise\PromiseInterface;
use Psr\Http\Message\RequestInterface;

/**
 * Signs the outgoing PSR-7 request and passes it down the stack.
 *
 * Everything the signature covers is read from the request itself rather than from
 * arguments the caller supplied earlier: the body is what Guzzle will send, the URI is what
 * Guzzle will dial. There is no second copy to fall out of step with the first.
 */
class SigningHandler
{
    /**
     * @param  callable(RequestInterface, array<string, mixed>): PromiseInterface  $handler
     */
    public function __construct(
        private $handler,
        private readonly Webhooks $webhooks,
        private readonly string $endpoint,
        private readonly ?int $timestamp = null,
    ) {}

    /**
     * @param  array<string, mixed>  $options
     */
    public function __invoke(RequestInterface $request, array $options): PromiseInterface
    {
        $stream = $request->getBody();
        $body = (string) $stream;

        // The stream has been read to its end; the handler below needs it from the start.
        if ($stream->isSeekable()) {
            $stream->rewind();
        }

        $signed = $this->webhooks->sign(
            $this->endpoint,
            new WebhookMessage(
                body: $body,
                headers: $this->headers($request),
                url: (string) $request->getUri(),
                formParameters: $this->formParameters($request, $body),
            ),
            $this->timestamp,
        );

        foreach ($signed->all() as $name => $value) {
            $request = $request->withHeader($name, $value);
        }

        return ($this->handler)($request, $options);
    }

    /**
     * Headers already on the request, so a scheme that reuses one it finds — Standard
     * Webhooks preserving an explicit `webhook-id` for a resend — signs the value that
     * will actually be sent rather than minting a fresh one.
     */
    private function headers(RequestInterface $request): Headers
    {
        $headers = [];

        foreach (array_keys($request->getHeaders()) as $name) {
            if (is_string($name)) {
                $headers[$name] = $request->getHeaderLine($name);
            }
        }

        return new Headers($headers);
    }

    /**
     * Form fields, for schemes that sign parameters rather than the body. Parsed from the
     * encoded body so that here too the signed values are the sent ones.
     *
     * @return array<string, string>
     */
    private function formParameters(RequestInterface $request, string $body): array
    {
        if (! str_contains($request->getHeaderLine('Content-Type'), 'application/x-www-form-urlencoded')) {
            return [];
        }

        parse_str($body, $parsed);

        $parameters = [];

        foreach ($parsed as $key => $value) {
            if (is_string($key) && is_string($value)) {
                $parameters[$key] = $value;
            }
        }

        return $parameters;
    }
}
