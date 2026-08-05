<?php

declare(strict_types=1);

use Cbox\WebhookSignature\Contracts\Webhooks;
use Cbox\WebhookSignature\ValueObjects\WebhookMessage;

/**
 * The diagnostic command.
 *
 * `webhook:sign` answers "can I produce something my endpoint accepts". This answers the
 * other question — a delivery the provider swears it sent correctly was refused, why —
 * and its most valuable behaviour is separating the two failures that look identical from
 * the outside.
 */
function capturedDelivery(string $endpoint, string $body, int $signedAt): string
{
    $headers = app(Webhooks::class)->sign($endpoint, WebhookMessage::make($body), $signedAt)->all();

    return $headers['X-Cbox-Signature'];
}

it('verifies a delivery that is still inside its window', function () {
    $this->fakeWebhookEndpoint('incoming', 'cbox', ['live' => 'the-secret']);
    $this->freezeWebhookClock(1_700_000_000);

    $body = '{"event_id":"evt_1","event":"invoice.paid"}';

    $this->artisan('webhook:verify', [
        'endpoint' => 'incoming',
        '--body' => $body,
        '--header' => ['X-Cbox-Signature: '.capturedDelivery('incoming', $body, 1_700_000_000)],
    ])
        ->expectsOutputToContain('Verified.')
        ->assertSuccessful();
});

it('separates a stale delivery from a forged one', function () {
    // The point of the command. A captured delivery has always aged out by the time it
    // reaches a terminal, so a naive re-run reports stale_timestamp and says nothing about
    // whether the signature was ever valid.
    $this->fakeWebhookEndpoint('incoming', 'cbox', 'the-secret');
    $clock = $this->freezeWebhookClock(1_700_000_000);

    $body = '{"event_id":"evt_1"}';
    $signature = capturedDelivery('incoming', $body, 1_700_000_000);

    $clock->advance(86_400);

    $this->artisan('webhook:verify', [
        'endpoint' => 'incoming',
        '--body' => $body,
        '--header' => ['X-Cbox-Signature: '.$signature],
    ])
        ->expectsOutputToContain('stale_timestamp')
        ->expectsOutputToContain('The signature itself is valid')
        ->assertSuccessful();
});

it('does not claim a stale delivery is fine when the signature is also wrong', function () {
    $this->fakeWebhookEndpoint('incoming', 'cbox', 'the-secret');
    $clock = $this->freezeWebhookClock(1_700_000_000);

    $body = '{"event_id":"evt_1"}';
    $signature = capturedDelivery('incoming', $body, 1_700_000_000);

    $clock->advance(86_400);

    // Same signature, different body: old *and* forged.
    $this->artisan('webhook:verify', [
        'endpoint' => 'incoming',
        '--body' => '{"event_id":"evt_TAMPERED"}',
        '--header' => ['X-Cbox-Signature: '.$signature],
    ])
        ->expectsOutputToContain('does not verify even with the window disabled')
        ->assertFailed();
});

it('evaluates a delivery at the instant it was signed', function () {
    $this->fakeWebhookEndpoint('incoming', 'cbox', 'the-secret');
    $clock = $this->freezeWebhookClock(1_700_000_000);

    $body = '{"event_id":"evt_1"}';
    $signature = capturedDelivery('incoming', $body, 1_700_000_000);

    $clock->advance(86_400);

    $this->artisan('webhook:verify', [
        'endpoint' => 'incoming',
        '--body' => $body,
        '--header' => ['X-Cbox-Signature: '.$signature],
        '--at' => '1700000000',
    ])
        ->expectsOutputToContain('Verified.')
        ->assertSuccessful();
});

it('explains a forged signature with the causes worth checking', function () {
    $this->fakeWebhookEndpoint('incoming', 'cbox', 'the-secret');
    $this->freezeWebhookClock(1_700_000_000);

    $this->artisan('webhook:verify', [
        'endpoint' => 'incoming',
        '--body' => '{}',
        '--header' => ['X-Cbox-Signature: t=1700000000,v1='.str_repeat('a', 64)],
    ])
        ->expectsOutputToContain('signature_mismatch')
        ->expectsOutputToContain('modified before verification')
        ->assertFailed();
});

it('names a missing secret as our fault rather than a bad delivery', function () {
    $this->fakeWebhookEndpoint('incoming', 'cbox', '');

    $this->artisan('webhook:verify', ['endpoint' => 'incoming', '--body' => '{}'])
        ->expectsOutputToContain('configuration fault')
        ->assertFailed();
});

it('reads headers from a file, the way they are copied out of a delivery log', function () {
    $this->fakeWebhookEndpoint('incoming', 'cbox', 'the-secret');
    $this->freezeWebhookClock(1_700_000_000);

    $body = '{"event_id":"evt_1"}';
    $path = tempnam(sys_get_temp_dir(), 'headers').'.txt';
    file_put_contents($path, "Content-Type: application/json\nX-Cbox-Signature: ".capturedDelivery('incoming', $body, 1_700_000_000)."\n");

    $this->artisan('webhook:verify', ['endpoint' => 'incoming', '--body' => $body, '--headers' => $path])
        ->expectsOutputToContain('Verified.')
        ->assertSuccessful();

    unlink($path);
});

it('fails cleanly on an unknown endpoint', function () {
    $this->artisan('webhook:verify', ['endpoint' => 'nope', '--body' => '{}'])->assertFailed();
});
