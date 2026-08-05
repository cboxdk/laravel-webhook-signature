<?php

declare(strict_types=1);

use Cbox\WebhookSignature\Contracts\Webhooks;
use Cbox\WebhookSignature\Enums\FailureReason;
use Cbox\WebhookSignature\Events\WebhookRefused;
use Cbox\WebhookSignature\Events\WebhookVerified;
use Cbox\WebhookSignature\Exceptions\SignatureVerificationFailed;
use Cbox\WebhookSignature\ValueObjects\WebhookMessage;
use Illuminate\Support\Facades\Event;

/**
 * Both outcomes are announced, so a host can observe verification without wrapping the
 * middleware.
 *
 * The refusal event carries the typed reason, which is the part that cannot be recovered
 * afterwards: once the middleware has returned its 401, whether this was our missing
 * secret, a skewed clock or a genuine forgery is gone unless something recorded it.
 */
it('announces a verified delivery, with the secret that proved it', function () {
    Event::fake();

    $this->fakeWebhookEndpoint('incoming', 'cbox', ['live' => 'the-secret']);
    $this->freezeWebhookClock();

    $body = '{"event_id":"evt_7","event":"invoice.paid"}';
    app(Webhooks::class)->verify('incoming', WebhookMessage::make($body, $this->webhookHeaders('incoming', $body)));

    Event::assertDispatched(WebhookVerified::class, function (WebhookVerified $event): bool {
        return $event->endpoint === 'incoming'
            && $event->webhook->eventId === 'evt_7'
            // The rotation signal: a listener recording this is how you learn the sender
            // has moved and the old secret can be retired.
            && $event->webhook->secretId === 'live';
    });
});

it('announces a refusal with the reason that decides the response', function (string $secrets, string $body, FailureReason $reason) {
    Event::fake();

    $this->fakeWebhookEndpoint('incoming', 'cbox', $secrets);
    $this->freezeWebhookClock();

    try {
        app(Webhooks::class)->verify('incoming', WebhookMessage::make($body, [
            'X-Cbox-Signature' => 't=1700000000,v1='.str_repeat('a', 64),
        ]));
    } catch (SignatureVerificationFailed) {
        // The throw is the contract; the event is what makes it observable.
    }

    Event::assertDispatched(WebhookRefused::class, fn (WebhookRefused $e): bool => $e->reason === $reason);
})->with([
    'a forged signature' => ['the-secret', '{}', FailureReason::SignatureMismatch],
    'our own missing secret' => ['', '{}', FailureReason::NoSecretConfigured],
]);

it('marks a configuration fault as ours, so it can be paged on separately', function () {
    Event::fake();

    $this->fakeWebhookEndpoint('incoming', 'cbox', '');

    try {
        app(Webhooks::class)->verify('incoming', WebhookMessage::make('{}'));
    } catch (SignatureVerificationFailed) {
        //
    }

    Event::assertDispatched(WebhookRefused::class, fn (WebhookRefused $e): bool => $e->isConfigurationFault());
});

it('announces a replayed delivery as a refusal too', function () {
    Event::fake();

    $this->fakeWebhookEndpoint('incoming', 'cbox', 'the-secret');
    $this->freezeWebhookClock();
    $this->trackWebhookReplays();

    $body = '{"event_id":"evt_9"}';
    $message = WebhookMessage::make($body, $this->webhookHeaders('incoming', $body));

    app(Webhooks::class)->verify('incoming', $message);

    try {
        app(Webhooks::class)->verify('incoming', $message);
    } catch (SignatureVerificationFailed) {
        //
    }

    Event::assertDispatched(WebhookRefused::class, fn (WebhookRefused $e): bool => $e->reason === FailureReason::Replayed);
});

it('carries nothing secret-derived, so a listener may forward it anywhere', function () {
    $event = new WebhookRefused('incoming', 'cbox', FailureReason::SignatureMismatch);

    expect((array) $event)->toBe([
        'endpoint' => 'incoming',
        'scheme' => 'cbox',
        'reason' => FailureReason::SignatureMismatch,
    ]);
});
