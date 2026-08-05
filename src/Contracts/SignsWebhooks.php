<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\Contracts;

use Cbox\WebhookSignature\ValueObjects\Headers;
use Cbox\WebhookSignature\ValueObjects\Secret;
use Cbox\WebhookSignature\ValueObjects\WebhookMessage;

/**
 * A scheme that can also produce the headers it verifies.
 *
 * Signing and verifying live on the same object on purpose. When the two halves are
 * separate classes — or separate packages — they drift, and the drift shows up as
 * deliveries your own receiver rejects. Here the canonical string is written once and
 * both directions use it, which makes the round trip a testable property rather than a
 * hope.
 *
 * It is also what makes the testing helpers possible: signing a request in a test uses
 * the exact code path the sender uses in production.
 *
 * Not every scheme can implement this. Mailgun puts its signature inside the JSON body,
 * so signing would mean rewriting the payload rather than adding headers; that scheme is
 * verify-only and says so.
 */
interface SignsWebhooks
{
    /**
     * The headers a sender should attach to this message.
     *
     * @param  int  $timestamp  unix timestamp to bind into the signature; ignored by schemes that do not carry one
     */
    public function sign(WebhookMessage $message, Secret $secret, int $timestamp): Headers;
}
