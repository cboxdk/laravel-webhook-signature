<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\Http;

use Cbox\WebhookSignature\Contracts\Webhooks;
use GuzzleHttp\Promise\PromiseInterface;
use Psr\Http\Message\RequestInterface;

/**
 * Guzzle middleware that signs a request at the moment it is sent.
 *
 * This is what lets `Http::webhookSignature('outbound')->post($url, $payload)` exist.
 *
 * The alternative — signing at the call site and attaching headers — forces the caller to
 * hold the encoded body in a variable and pass it to two places: the signer and the client.
 * The two are then independent, so `sign($json)` followed by `->post($url, $array)` signs
 * one byte string and sends another, and the receiver rejects everything. It is the
 * outbound twin of verifying `$request->all()` instead of the raw body, and it is just as
 * easy to write and just as confusing to debug.
 *
 * Signing here removes the possibility rather than documenting it. By the time this runs,
 * Guzzle has produced the final request: the body is the exact byte string about to go on
 * the wire, and the URI is the one about to be dialled — which is also what makes correct
 * outbound signing possible for URL-signing schemes like Twilio.
 */
class SignRequestMiddleware
{
    public function __construct(
        private readonly Webhooks $webhooks,
        private readonly string $endpoint,
        private readonly ?int $timestamp = null,
    ) {}

    /**
     * @param  callable(RequestInterface, array<string, mixed>): PromiseInterface  $handler
     */
    public function __invoke(callable $handler): SigningHandler
    {
        return new SigningHandler($handler, $this->webhooks, $this->endpoint, $this->timestamp);
    }
}
