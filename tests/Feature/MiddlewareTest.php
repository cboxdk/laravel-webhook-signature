<?php

declare(strict_types=1);

use Cbox\WebhookSignature\Contracts\Webhooks;
use Cbox\WebhookSignature\Exceptions\ConfigurationError;
use Cbox\WebhookSignature\ValueObjects\Headers;
use Cbox\WebhookSignature\ValueObjects\VerifiedWebhook;
use Cbox\WebhookSignature\ValueObjects\WebhookMessage;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;

/**
 * The route middleware end to end, through a real request.
 *
 * These use the package's own testing trait to sign, which is the point: the trait signs
 * with the production signing code, so if the canonical string were wrong these would
 * still pass — and PublishedVectorsTest is what stops that. What these prove is the HTTP
 * behaviour: the right status codes, and a verified payload reaching the controller.
 */
beforeEach(function () {
    Route::post('/webhooks/incoming', function (Request $request) {
        $verified = VerifiedWebhook::fromRequest($request);

        return response()->json([
            'scheme' => $verified?->scheme,
            'event' => $verified?->json()['event'] ?? null,
            'secret' => $verified?->secretId,
        ]);
    })->middleware('webhook.signature:incoming');
});

it('lets a correctly signed delivery through to the controller', function () {
    $this->fakeWebhookEndpoint('incoming', 'cbox', ['live' => 'the-secret']);
    $this->freezeWebhookClock();

    $this->postSignedWebhook('/webhooks/incoming', 'incoming', ['event' => 'invoice.paid'])
        ->assertOk()
        ->assertJson(['scheme' => 'cbox', 'event' => 'invoice.paid', 'secret' => 'live']);
});

it('answers 401 when the signature is absent', function () {
    $this->fakeWebhookEndpoint('incoming', 'cbox', 'the-secret');

    $this->postUnsignedWebhook('/webhooks/incoming', ['event' => 'invoice.paid'])
        ->assertUnauthorized();
});

it('answers 401 when the body was altered in transit', function () {
    $this->fakeWebhookEndpoint('incoming', 'cbox', 'the-secret');
    $this->freezeWebhookClock();

    $headers = $this->webhookHeaders('incoming', json_encode(['amount' => 100]) ?: '{}');

    $this->call(
        'POST',
        '/webhooks/incoming',
        [],
        [],
        [],
        $this->transformHeadersToServerVars(['Content-Type' => 'application/json', ...$headers]),
        json_encode(['amount' => 100_000]) ?: '{}',
    )->assertUnauthorized();
});

it('answers 500, not 401, when our own secret is missing', function () {
    // A 401 tells the provider the delivery was bad and eventually stops the retries. The
    // delivery was fine; we were broken. 500 is retryable, so the events survive the fix.
    $this->fakeWebhookEndpoint('incoming', 'cbox', []);

    $this->postUnsignedWebhook('/webhooks/incoming', ['event' => 'invoice.paid'])
        ->assertStatus(500);
});

it('refuses a delivery whose timestamp has aged out', function () {
    $this->fakeWebhookEndpoint('incoming', 'cbox', 'the-secret', tolerance: 60);
    $clock = $this->freezeWebhookClock();

    $headers = $this->webhookHeaders('incoming', '{"event":"invoice.paid"}');

    $clock->advance(61);

    $this->call(
        'POST',
        '/webhooks/incoming',
        [],
        [],
        [],
        $this->transformHeadersToServerVars(['Content-Type' => 'application/json', ...$headers]),
        '{"event":"invoice.paid"}',
    )->assertUnauthorized();
});

it('verifies a form-encoded Twilio callback against the URL it was sent to', function () {
    Route::post('/webhooks/voice', fn (): string => 'ok')->middleware('webhook.signature:voice');

    $this->fakeWebhookEndpoint('voice', 'twilio', 'the-auth-token');

    $parameters = ['CallSid' => 'CA123', 'From' => '+4512345678'];
    $url = url('/webhooks/voice');

    // Signed the way Twilio does it: over the URL plus the sorted parameters, with no
    // involvement from the body at all.
    $signature = app(Webhooks::class)->sign(
        'voice',
        new WebhookMessage('', new Headers, $url, $parameters),
    );

    $this->call(
        'POST',
        '/webhooks/voice',
        $parameters,
        [],
        [],
        $this->transformHeadersToServerVars($signature->all()),
    )->assertOk();
});

it('refuses to hand a controller an unverified request', function () {
    // Null has exactly one cause — the route is not behind the middleware — and it is a
    // wiring mistake, not a runtime condition. A controller that forgets to check would
    // otherwise treat an unverified request as merely lacking metadata.
    Route::post('/unprotected', fn (Request $request) => VerifiedWebhook::fromRequestOrFail($request)->json());

    $this->withoutExceptionHandling();

    expect(fn () => $this->postJson('/unprotected', ['event' => 'ping']))
        ->toThrow(LogicException::class, 'has not been proven authentic');
});

it('still allows the nullable accessor for a caller that genuinely handles it', function () {
    Route::post('/optional', fn (Request $request) => [
        'verified' => VerifiedWebhook::fromRequest($request) !== null,
    ]);

    $this->postJson('/optional', ['event' => 'ping'])->assertJson(['verified' => false]);
});

it('surfaces a typo in the middleware parameter as a wiring error, not a 401', function () {
    // A 401 would tell the provider its delivery was bad and eventually stop the retries,
    // when in fact the route names an endpoint that does not exist. That is our bug, and
    // it must not be answered as though it were theirs.
    Route::post('/typo', fn (): string => 'ok')->middleware('webhook.signature:githbu');

    $this->withoutExceptionHandling();

    expect(fn () => $this->postJson('/typo', ['action' => 'opened']))
        ->toThrow(ConfigurationError::class, 'Unknown webhook endpoint [githbu]');
});
