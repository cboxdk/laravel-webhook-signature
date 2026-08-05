<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\Events;

use Cbox\WebhookSignature\ValueObjects\VerifiedWebhook;

/**
 * A delivery was proven authentic.
 *
 * The useful signal on this one is not "a webhook arrived" — the host's own controller
 * already knows that. It is {@see VerifiedWebhook::$secretId}: during a rotation, a
 * listener that records which secret verified is what tells you the sender has moved and
 * the old secret can be retired. Without it, retiring a secret is a guess.
 */
readonly class WebhookVerified
{
    public function __construct(
        public string $endpoint,
        public VerifiedWebhook $webhook,
    ) {}
}
