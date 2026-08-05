<?php

declare(strict_types=1);

use Cbox\WebhookSignature\Contracts\Webhooks;
use Cbox\WebhookSignature\Exceptions\ConfigurationError;
use Cbox\WebhookSignature\ValueObjects\Headers;
use Cbox\WebhookSignature\ValueObjects\WebhookMessage;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;

/**
 * Outbound signing through the HTTP client.
 *
 * Each of these verifies the request that was actually sent, rather than asserting that
 * some header is present. That is the property worth testing: the bytes on the wire must
 * verify against the same endpoint that signed them, because a signature over a body the
 * client then re-encoded is the classic way outbound signing silently breaks.
 */
it('signs the request the client actually sends', function () {
    $this->fakeWebhookEndpoint('outbound', 'cbox', ['live' => 'the-secret']);
    $this->freezeWebhookClock(1_700_000_000);

    Http::fake();

    Http::webhookSignature('outbound')->post('https://example.test/hook', ['event' => 'invoice.paid']);

    Http::assertSent(function (Request $request): bool {
        $verified = app(Webhooks::class)->verify(
            'outbound',
            WebhookMessage::make($request->body(), $request->headers()),
        );

        expect($verified->json())->toBe(['event' => 'invoice.paid'])
            ->and($verified->secretId)->toBe('live');

        return true;
    });
});

it('signs the body byte-for-byte, including whatever encoding the client chose', function () {
    // The bug this rules out: signing a string the caller encoded, then letting the client
    // encode the array again. The two differ in escaping, and every delivery is refused.
    $this->fakeWebhookEndpoint('outbound', 'cbox', 'the-secret');
    $this->freezeWebhookClock(1_700_000_000);

    Http::fake();

    Http::webhookSignature('outbound')->post('https://example.test/hook', [
        'customer' => 'Åge Sørensen',
        'note' => 'a/b "quoted"',
    ]);

    Http::assertSent(function (Request $request): bool {
        // Verification is over the exact transmitted bytes; if the middleware had signed a
        // separately-encoded copy, this would throw.
        app(Webhooks::class)->verify('outbound', WebhookMessage::make($request->body(), $request->headers()));

        return true;
    });
});

it('signs the URL that is actually dialled, for schemes that cover it', function () {
    $this->fakeWebhookEndpoint('voice', 'twilio', 'the-auth-token');

    Http::fake();

    Http::webhookSignature('voice')
        ->asForm()
        ->post('https://example.test/voice?tenant=7', ['From' => '+4512345678', 'Digits' => '1']);

    Http::assertSent(function (Request $request): bool {
        $verified = app(Webhooks::class)->verify('voice', new WebhookMessage(
            body: $request->body(),
            headers: new Headers($request->headers()),
            url: $request->url(),
            formParameters: ['From' => '+4512345678', 'Digits' => '1'],
        ));

        expect($verified->scheme)->toBe('twilio');

        return true;
    });
});

it('chains with the rest of the HTTP client', function () {
    $this->fakeWebhookEndpoint('outbound', 'cbox', 'the-secret');
    $this->freezeWebhookClock(1_700_000_000);

    Http::fake();

    Http::webhookSignature('outbound')
        ->timeout(5)
        ->withHeader('X-Tenant', '7')
        ->post('https://example.test/hook', ['event' => 'ping']);

    Http::assertSent(function (Request $request): bool {
        expect($request->header('X-Tenant'))->toBe(['7']);

        app(Webhooks::class)->verify('outbound', WebhookMessage::make($request->body(), $request->headers()));

        return true;
    });
});

it('signs a request that carries no body at all', function () {
    $this->fakeWebhookEndpoint('outbound', 'cbox', 'the-secret');
    $this->freezeWebhookClock(1_700_000_000);

    Http::fake();

    Http::webhookSignature('outbound')->post('https://example.test/ping');

    Http::assertSent(fn (Request $request): bool => $request->hasHeader('X-Cbox-Signature'));
});

it('fails before sending anything when the endpoint cannot sign', function () {
    $this->fakeWebhookEndpoint('mailgun', 'mailgun', 'key');

    Http::fake();

    expect(fn () => Http::webhookSignature('mailgun')->post('https://example.test/hook', ['a' => 1]))
        ->toThrow(ConfigurationError::class);

    Http::assertNothingSent();
});
