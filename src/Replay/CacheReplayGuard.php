<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\Replay;

use Cbox\WebhookSignature\Contracts\ReplayGuard;
use Illuminate\Contracts\Cache\Factory as CacheFactory;

/**
 * Single-use enforcement backed by the cache.
 *
 * The atomicity requirement in {@see ReplayGuard} is met by `add()`, which is a
 * store-level compare-and-set rather than a read followed by a write. The distinction is
 * not academic: providers retry on timeout, so the same delivery genuinely does arrive
 * twice at once, and a get-then-put would let both copies through.
 *
 * Choose the store deliberately. On more than one node, `array` or `file` gives each node
 * its own memory of what it has seen, so a replay simply needs to reach a different node
 * — a guard that reports success and enforces nothing. Redis, Memcached, or a shared
 * database store are the correct choices.
 *
 * Keys are hashed before they reach the store, so a cache dump never contains signature
 * material or provider event ids.
 */
class CacheReplayGuard implements ReplayGuard
{
    public function __construct(
        private readonly CacheFactory $cache,
        private readonly ?string $store = null,
        private readonly string $prefix = 'cbox:webhook-signature:',
    ) {}

    public function firstSeen(string $key, int $ttlSeconds): bool
    {
        return $this->cache->store($this->store)->add(
            $this->prefix.hash('sha256', $key),
            true,
            max(1, $ttlSeconds),
        );
    }
}
