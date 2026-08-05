<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\Testing;

use Cbox\WebhookSignature\Contracts\ReplayGuard;

/**
 * An in-memory replay guard for tests.
 *
 * Deliberately not offered as a production driver: per-process memory cannot enforce
 * single use across more than one node, and a guard that looks like it works while
 * enforcing nothing is the worst outcome available. In a test there is one process, so it
 * is exactly right.
 */
class ArrayReplayGuard implements ReplayGuard
{
    /** @var array<string, true> */
    private array $seen = [];

    public function firstSeen(string $key, int $ttlSeconds): bool
    {
        if (isset($this->seen[$key])) {
            return false;
        }

        $this->seen[$key] = true;

        return true;
    }

    public function forget(): void
    {
        $this->seen = [];
    }

    /** @return list<string> */
    public function keys(): array
    {
        return array_keys($this->seen);
    }
}
