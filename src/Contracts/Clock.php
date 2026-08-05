<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\Contracts;

/**
 * The current unix timestamp.
 *
 * A one-method interface earns its place here because the entire replay defence is a
 * comparison against "now": without an injectable clock, testing the tolerance window
 * means either sleeping or asserting nothing, and a security control that cannot be
 * tested is one you should not claim.
 */
interface Clock
{
    public function now(): int;
}
