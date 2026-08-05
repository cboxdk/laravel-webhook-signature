<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\ValueObjects;

/**
 * The time-dependent inputs to a verification, passed in rather than read from the
 * ambient clock.
 *
 * Two reasons. First, testability: replay-window behaviour is only testable if "now" is
 * an argument. Second, correctness: a single verification must evaluate every timestamp
 * check against one instant, or a slow verification could pass one bound and fail the
 * other.
 */
readonly class VerificationContext
{
    /**
     * @param  int  $now  unix timestamp treated as the moment of verification
     * @param  int|null  $toleranceSeconds  how far the delivery's own timestamp may sit from `$now`; null disables the window
     */
    public function __construct(
        public int $now,
        public ?int $toleranceSeconds = 300,
    ) {}

    public function withTolerance(?int $seconds): self
    {
        return new self($this->now, $seconds);
    }
}
