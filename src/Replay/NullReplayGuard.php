<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\Replay;

use Cbox\WebhookSignature\Contracts\ReplayGuard;

/**
 * The default: no single-use enforcement.
 *
 * Off by default because the guard is only correct against a store shared by every node,
 * and this package cannot tell whether the host's cache is one. A control that silently
 * does nothing is worse than an absent one, so it stays off until an operator turns it on
 * having chosen the store.
 *
 * With this guard in place, the replay defence is the tolerance window alone — which
 * bounds a captured delivery's usefulness to the width of the window, and does not remove
 * it.
 */
class NullReplayGuard implements ReplayGuard
{
    public function firstSeen(string $key, int $ttlSeconds): bool
    {
        return true;
    }
}
