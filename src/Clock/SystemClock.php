<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\Clock;

use Cbox\WebhookSignature\Contracts\Clock;

/**
 * The wall clock.
 *
 * Every timestamp check is a comparison against this, which makes host clock drift a
 * verification concern: a server minutes behind will reject genuine deliveries as
 * future-dated, and one minutes ahead will reject them as stale. NTP is a prerequisite
 * for the window, not an optional nicety.
 */
class SystemClock implements Clock
{
    public function now(): int
    {
        return time();
    }
}
