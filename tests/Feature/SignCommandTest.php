<?php

declare(strict_types=1);

/**
 * The artisan helper. Its value is that it signs with the production code path, so a
 * request built from its output is genuine in the ways that matter — unlike a curl command
 * with a signature you computed by hand.
 */
it('prints the headers for a signed payload', function () {
    $this->fakeWebhookEndpoint('incoming', 'cbox', 'the-secret');
    $this->freezeWebhookClock(1_700_000_000);

    $this->artisan('webhook:sign', ['endpoint' => 'incoming', '--body' => '{"event":"ping"}'])
        ->expectsOutputToContain('X-Cbox-Timestamp: 1700000000')
        ->expectsOutputToContain('X-Cbox-Signature: t=1700000000,v1=')
        ->assertSuccessful();
});

it('reads the body from a file', function () {
    $this->fakeWebhookEndpoint('incoming', 'cbox', 'the-secret');
    $this->freezeWebhookClock(1_700_000_000);

    $path = tempnam(sys_get_temp_dir(), 'webhook').'.json';
    file_put_contents($path, '{"event":"ping"}');

    $this->artisan('webhook:sign', ['endpoint' => 'incoming', '--file' => $path])
        ->expectsOutputToContain('X-Cbox-Signature:')
        ->assertSuccessful();

    unlink($path);
});

it('emits a runnable curl command', function () {
    $this->fakeWebhookEndpoint('incoming', 'cbox', 'the-secret');
    $this->freezeWebhookClock(1_700_000_000);

    $this->artisan('webhook:sign', ['endpoint' => 'incoming', '--body' => '{"event":"ping"}', '--curl' => true])
        ->expectsOutputToContain('curl -X POST')
        ->assertSuccessful();
});

it('fails cleanly on an unknown endpoint', function () {
    $this->artisan('webhook:sign', ['endpoint' => 'nope', '--body' => '{}'])
        ->assertFailed();
});

it('fails cleanly when the body file cannot be read', function () {
    $this->fakeWebhookEndpoint('incoming', 'cbox', 'the-secret');

    $this->artisan('webhook:sign', ['endpoint' => 'incoming', '--file' => '/does/not/exist.json'])
        ->assertFailed();
});
