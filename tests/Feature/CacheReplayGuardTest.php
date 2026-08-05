<?php

declare(strict_types=1);

use Cbox\WebhookSignature\Replay\CacheReplayGuard;
use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Illuminate\Support\Facades\Cache;

/**
 * The production replay guard, against a real cache store.
 *
 * Everything else in the suite exercises `ArrayReplayGuard`, which is a plain in-memory
 * map — so it proves the manager's wiring and nothing about the driver that actually runs
 * in production. These cover the guard itself.
 *
 * The property that matters is that it uses `add()`, a store-level compare-and-set, rather
 * than a read followed by a write. Providers retry on timeout, so the same delivery
 * genuinely does arrive twice at once; a get-then-put would let both copies through under
 * exactly the conditions the guard exists for. A single-process test cannot reproduce that
 * race, but it can prove the semantics the race depends on.
 */
it('reports a key as new exactly once', function () {
    $guard = new CacheReplayGuard(app(CacheFactory::class), 'array');

    expect($guard->firstSeen('delivery-1', 60))->toBeTrue()
        ->and($guard->firstSeen('delivery-1', 60))->toBeFalse()
        ->and($guard->firstSeen('delivery-2', 60))->toBeTrue();
});

it('never writes the key material itself into the store', function () {
    // A cache dump should not hand anyone a list of provider event ids, let alone
    // signature material.
    $guard = new CacheReplayGuard(app(CacheFactory::class), 'array');
    $guard->firstSeen('cbox:id:evt_sensitive_42', 60);

    expect(Cache::store('array')->get('cbox:webhook-signature:cbox:id:evt_sensitive_42'))->toBeNull()
        ->and(Cache::store('array')->get('cbox:webhook-signature:'.hash('sha256', 'cbox:id:evt_sensitive_42')))->toBeTrue();
});

it('honours the configured store rather than the application default', function () {
    // Which store is used is the whole correctness argument for this guard: on a per-node
    // store it enforces nothing. So it has to actually reach the one it was given.
    $guard = new CacheReplayGuard(app(CacheFactory::class), 'array');
    $guard->firstSeen('delivery-3', 60);

    expect(Cache::store('array')->get('cbox:webhook-signature:'.hash('sha256', 'delivery-3')))->toBeTrue();
});

it('refuses a zero or negative TTL rather than caching forever', function () {
    // A TTL of 0 means "no expiry" to some stores and "already expired" to others. Either
    // reading is a bug here, so the guard floors it.
    $guard = new CacheReplayGuard(app(CacheFactory::class), 'array');

    expect($guard->firstSeen('delivery-4', 0))->toBeTrue()
        ->and($guard->firstSeen('delivery-4', 0))->toBeFalse();
});

it('uses a prefix, so it cannot collide with the host\'s own cache keys', function () {
    $guard = new CacheReplayGuard(app(CacheFactory::class), 'array', 'custom-prefix:');
    $guard->firstSeen('delivery-5', 60);

    expect(Cache::store('array')->get('custom-prefix:'.hash('sha256', 'delivery-5')))->toBeTrue();
});
