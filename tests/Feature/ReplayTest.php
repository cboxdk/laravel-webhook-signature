<?php

declare(strict_types=1);

use Cbox\WebhookSignature\Contracts\ReplayGuard;
use Cbox\WebhookSignature\Contracts\Webhooks;
use Cbox\WebhookSignature\Enums\FailureReason;
use Cbox\WebhookSignature\Exceptions\SignatureVerificationFailed;
use Cbox\WebhookSignature\Replay\CacheReplayGuard;
use Cbox\WebhookSignature\Replay\NullReplayGuard;
use Cbox\WebhookSignature\ValueObjects\VerifiedWebhook;
use Cbox\WebhookSignature\ValueObjects\WebhookMessage;

/**
 * Single-use enforcement.
 *
 * The window bounds how long a captured delivery stays useful; it does not stop the
 * capture being used inside that time. These cover the guard that does, and — just as
 * importantly — that it is off unless an operator turned it on, since a guard against a
 * per-node store would report success while enforcing nothing.
 */
it('is off by default', function () {
    expect(app(ReplayGuard::class))->toBeInstanceOf(NullReplayGuard::class);
});

it('uses the cache once enabled', function () {
    config()->set('webhook-signature.replay.enabled', true);
    app()->forgetInstance(ReplayGuard::class);

    expect(app(ReplayGuard::class))->toBeInstanceOf(CacheReplayGuard::class);
});

it('accepts a delivery once and refuses the identical retry', function () {
    $this->fakeWebhookEndpoint('incoming', 'cbox', 'the-secret');
    $this->freezeWebhookClock();
    $this->trackWebhookReplays();

    $body = '{"event_id":"evt_42","event":"invoice.paid"}';
    $headers = $this->webhookHeaders('incoming', $body);
    $message = WebhookMessage::make($body, $headers);

    $webhooks = app(Webhooks::class);

    expect($webhooks->verify('incoming', $message)->eventId)->toBe('evt_42');

    try {
        $webhooks->verify('incoming', $message);

        throw new RuntimeException('The retry should have been refused.');
    } catch (SignatureVerificationFailed $e) {
        expect($e->reason)->toBe(FailureReason::Replayed);
    }
});

it('keys on the provider event id, so a re-signed copy of the same event is still caught', function () {
    $this->fakeWebhookEndpoint('incoming', 'cbox', 'the-secret');
    $clock = $this->freezeWebhookClock();
    $this->trackWebhookReplays();

    $body = '{"event_id":"evt_42","event":"invoice.paid"}';
    $webhooks = app(Webhooks::class);

    $webhooks->verify('incoming', WebhookMessage::make($body, $this->webhookHeaders('incoming', $body)));

    // A second, genuinely fresh signature over the same event: valid cryptographically,
    // but the same event id, so it must not be processed twice.
    $clock->advance(10);

    expect(fn () => $webhooks->verify('incoming', WebhookMessage::make($body, $this->webhookHeaders('incoming', $body))))
        ->toThrow(SignatureVerificationFailed::class);
});

it('falls back to the signature when the provider sends no event id', function () {
    $withoutId = new VerifiedWebhook(scheme: 'shopify', body: '{}', signature: 'abc123');
    $withId = new VerifiedWebhook(scheme: 'shopify', body: '{}', signature: 'abc123', eventId: 'evt_1');

    expect($withoutId->replayKey())->toBe('shopify:sig:'.hash('sha256', 'abc123'))
        ->and($withId->replayKey())->toBe('shopify:id:evt_1')
        // The key is hashed, so the guard's store never holds signature material.
        ->and($withoutId->replayKey())->not->toContain('abc123');
});

it('lets an endpoint opt out of single-use enforcement', function () {
    $this->fakeWebhookEndpoint('incoming', 'cbox', 'the-secret');
    $this->freezeWebhookClock();
    $this->trackWebhookReplays();

    $endpoints = config('webhook-signature.endpoints');
    $endpoints['incoming']['replay'] = false;
    config()->set('webhook-signature.endpoints', $endpoints);

    $body = '{"event_id":"evt_42"}';
    $message = WebhookMessage::make($body, $this->webhookHeaders('incoming', $body));

    $webhooks = app(Webhooks::class);
    $webhooks->verify('incoming', $message);

    expect($webhooks->verify('incoming', $message)->eventId)->toBe('evt_42');
});

it('records the key exactly once under concurrency-shaped repetition', function () {
    $guard = $this->trackWebhookReplays();

    expect($guard->firstSeen('k', 60))->toBeTrue()
        ->and($guard->firstSeen('k', 60))->toBeFalse()
        ->and($guard->keys())->toBe(['k']);
});
