<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\Support;

use Cbox\WebhookSignature\Enums\FailureReason;
use Cbox\WebhookSignature\Exceptions\SignatureVerificationFailed;
use Cbox\WebhookSignature\ValueObjects\VerificationContext;

/**
 * Parsing and window checks for the timestamp a scheme binds into its signature.
 *
 * Binding a timestamp into the signed bytes is what makes a delivery expire. Without it,
 * a captured request stays valid forever, because a MAC over the body alone says nothing
 * about *when* the body was signed. The window is checked here; the binding itself is the
 * scheme's job, and a scheme that does not bind one reports a null default tolerance
 * rather than pretending to have a window.
 */
class Timestamp
{
    /**
     * @throws SignatureVerificationFailed when the value is absent or not a unix timestamp
     */
    public static function parse(?string $value, string $scheme): int
    {
        if ($value === null || $value === '') {
            throw SignatureVerificationFailed::because(FailureReason::MissingTimestamp, $scheme);
        }

        $value = trim($value);

        // Explicitly not `is_numeric`: that accepts "1e9", " 12", hex floats and
        // leading-plus forms, all of which cast to something surprising.
        if (! ctype_digit($value)) {
            throw SignatureVerificationFailed::because(FailureReason::MalformedTimestamp, $scheme);
        }

        return (int) $value;
    }

    /**
     * Reject a timestamp outside the tolerance window.
     *
     * The window is two-sided. Rejecting only old timestamps leaves a forward-dated
     * delivery valid for as long as the sender cares to post-date it, which reopens
     * exactly the replay hole the window is there to close.
     *
     * @throws SignatureVerificationFailed
     */
    public static function guardWindow(int $timestamp, VerificationContext $context, string $scheme): void
    {
        $tolerance = $context->toleranceSeconds;

        if ($tolerance === null) {
            return;
        }

        if ($timestamp < $context->now - $tolerance) {
            throw SignatureVerificationFailed::because(FailureReason::StaleTimestamp, $scheme);
        }

        if ($timestamp > $context->now + $tolerance) {
            throw SignatureVerificationFailed::because(FailureReason::FutureTimestamp, $scheme);
        }
    }
}
