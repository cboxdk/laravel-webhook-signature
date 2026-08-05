<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\Facades;

use Cbox\WebhookSignature\Contracts\SignatureScheme;
use Cbox\WebhookSignature\Contracts\Webhooks as WebhooksContract;
use Cbox\WebhookSignature\ValueObjects\Headers;
use Cbox\WebhookSignature\ValueObjects\VerifiedWebhook;
use Cbox\WebhookSignature\ValueObjects\WebhookMessage;
use Illuminate\Support\Facades\Facade;

/**
 * @method static VerifiedWebhook verify(string $endpoint, WebhookMessage $message)
 * @method static Headers sign(string $endpoint, WebhookMessage|string $message, ?int $timestamp = null)
 * @method static SignatureScheme scheme(string $name)
 * @method static void extend(SignatureScheme $scheme)
 *
 * @see WebhooksContract
 */
class Webhooks extends Facade
{
    protected static function getFacadeAccessor(): string
    {
        return WebhooksContract::class;
    }
}
