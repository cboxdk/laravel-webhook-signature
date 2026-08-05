<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\Testing;

use Cbox\WebhookSignature\Contracts\Clock;

/**
 * A clock you control, so the tolerance window can actually be tested.
 *
 * Without this, asserting that a delivery expires means either sleeping through the
 * window or asserting nothing — and an untested window is a replay defence you cannot
 * honestly claim to have.
 */
class FrozenClock implements Clock
{
    public function __construct(private int $timestamp) {}

    public function now(): int
    {
        return $this->timestamp;
    }

    public function set(int $timestamp): self
    {
        $this->timestamp = $timestamp;

        return $this;
    }

    /** Move the clock forward, e.g. past a tolerance window. */
    public function advance(int $seconds): self
    {
        $this->timestamp += $seconds;

        return $this;
    }
}
