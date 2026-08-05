<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\Contracts;

/**
 * Single-use enforcement for a delivery that has already been proven authentic.
 *
 * A timestamp window shrinks the replay opportunity to the width of the window; it does
 * not remove it. Inside that window a captured request is still a valid request. Closing
 * the gap needs memory of what has already been seen, which is what this provides.
 *
 * It is opt-in because it needs a shared store to be correct: on a multi-node deployment
 * a per-process cache would let a replay through by hitting a different node. Enabling it
 * against an array or per-node store would be a control that appears to work and does
 * not — worse than not having it.
 */
interface ReplayGuard
{
    /**
     * Record this delivery and report whether it is new.
     *
     * MUST be atomic: two concurrent deliveries with the same key must not both be told
     * they are new. Returning false means "already seen" — the caller refuses.
     *
     * @param  string  $key  an identifier already scoped to the scheme by the caller
     * @param  int  $ttlSeconds  how long to remember it; at least as long as the tolerance window
     */
    public function firstSeen(string $key, int $ttlSeconds): bool;
}
