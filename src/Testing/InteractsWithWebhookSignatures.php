<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\Testing;

use Cbox\WebhookSignature\Contracts\Clock;
use Cbox\WebhookSignature\Contracts\ReplayGuard;
use Cbox\WebhookSignature\Contracts\Webhooks;
use Cbox\WebhookSignature\ValueObjects\WebhookMessage;
use Illuminate\Testing\TestResponse;
use Symfony\Component\HttpFoundation\Response;

/**
 * Test helpers for endpoints protected by signature verification.
 *
 * The problem this solves is mundane and constant: once a route requires a valid
 * signature, every test that posts to it has to produce one. Hand-computing that in the
 * test duplicates the implementation, and mocking the verifier away tests a route that
 * nobody verifies.
 *
 * So these helpers sign with the real signing code, through the real configuration. A
 * test that passes here exercises the same bytes production does, and a change that
 * breaks the wire format breaks the tests rather than the deployment.
 *
 * Everything ambient is resolved through the container rather than through inherited
 * properties, so the trait composes onto a plain application test case and onto a
 * package's Testbench case alike.
 */
trait InteractsWithWebhookSignatures
{
    /**
     * Provided by whichever framework test case this trait is composed onto. Declared
     * here so the helpers type-check without binding the trait to one base class.
     *
     * @param  array<string, mixed>  $parameters
     * @param  array<string, mixed>  $cookies
     * @param  array<string, mixed>  $files
     * @param  array<string, mixed>  $server
     * @return TestResponse<Response>
     */
    abstract public function call($method, $uri, $parameters = [], $cookies = [], $files = [], $server = [], $content = null);

    /**
     * Register an endpoint for the duration of the test, so a test does not depend on
     * whatever the host application happens to have configured.
     *
     * @param  string|list<string>|array<string, string>  $secrets
     */
    protected function fakeWebhookEndpoint(
        string $name,
        string $scheme,
        string|array $secrets = 'test-secret',
        ?int $tolerance = null,
    ): static {
        $endpoint = ['scheme' => $scheme, 'secrets' => $secrets];

        if ($tolerance !== null) {
            $endpoint['tolerance'] = $tolerance;
        }

        $endpoints = config('webhook-signature.endpoints', []);
        $endpoints = is_array($endpoints) ? $endpoints : [];
        $endpoints[$name] = $endpoint;

        config()->set('webhook-signature.endpoints', $endpoints);

        return $this;
    }

    /**
     * Pin the clock so timestamp-bound schemes are deterministic, and hand back the clock
     * so a test can advance it past the tolerance window.
     */
    protected function freezeWebhookClock(?int $timestamp = null): FrozenClock
    {
        $clock = new FrozenClock($timestamp ?? 1_700_000_000);

        app()->instance(Clock::class, $clock);
        app()->forgetInstance(Webhooks::class);

        return $clock;
    }

    /** Turn on single-use enforcement with an in-memory guard for this test. */
    protected function trackWebhookReplays(): ArrayReplayGuard
    {
        $guard = new ArrayReplayGuard;

        config()->set('webhook-signature.replay.enabled', true);
        app()->instance(ReplayGuard::class, $guard);
        app()->forgetInstance(Webhooks::class);

        return $guard;
    }

    /**
     * The headers a genuine sender would attach to this body.
     *
     * @return array<string, string>
     */
    protected function webhookHeaders(
        string $endpoint,
        string $body,
        ?int $timestamp = null,
        string $url = '',
    ): array {
        return $this->webhooks()
            ->sign($endpoint, WebhookMessage::make($body, [], $url), $timestamp)
            ->all();
    }

    /**
     * POST a correctly signed JSON payload.
     *
     * The body is encoded once and both signed and sent, because signing one encoding and
     * sending another is precisely the bug these helpers exist to make impossible.
     *
     * @param  array<string, mixed>|string  $payload
     * @param  array<string, string>  $headers
     * @return TestResponse<Response>
     */
    protected function postSignedWebhook(
        string $uri,
        string $endpoint,
        array|string $payload = [],
        ?int $timestamp = null,
        array $headers = [],
    ): TestResponse {
        $body = is_string($payload) ? $payload : (json_encode($payload) ?: '{}');

        return $this->call('POST', $uri, [], [], [], $this->serverVars([
            'Content-Type' => 'application/json',
            ...$this->webhookHeaders($endpoint, $body, $timestamp, url($uri)),
            ...$headers,
        ]), $body);
    }

    /**
     * POST a payload whose signature is missing, to assert the endpoint actually refuses.
     *
     * A suite that only ever posts valid signatures proves the happy path and nothing
     * about the control, which is the half that matters.
     *
     * @param  array<string, mixed>|string  $payload
     * @return TestResponse<Response>
     */
    protected function postUnsignedWebhook(string $uri, array|string $payload = []): TestResponse
    {
        $body = is_string($payload) ? $payload : (json_encode($payload) ?: '{}');

        return $this->call('POST', $uri, [], [], [], $this->serverVars([
            'Content-Type' => 'application/json',
        ]), $body);
    }

    /**
     * Header names as CGI server variables, the way the framework's own request factory
     * expects them.
     *
     * @param  array<string, string>  $headers
     * @return array<string, string>
     */
    private function serverVars(array $headers): array
    {
        $server = [];

        foreach ($headers as $name => $value) {
            $name = strtr(strtoupper($name), '-', '_');

            if (! str_starts_with($name, 'HTTP_') && $name !== 'CONTENT_TYPE' && $name !== 'REMOTE_ADDR') {
                $name = 'HTTP_'.$name;
            }

            $server[$name] = $value;
        }

        return $server;
    }

    private function webhooks(): Webhooks
    {
        /** @var Webhooks $webhooks */
        $webhooks = app(Webhooks::class);

        return $webhooks;
    }
}
