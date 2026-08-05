<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\Http;

use Cbox\WebhookSignature\Contracts\Webhooks;
use Cbox\WebhookSignature\Exceptions\SignatureVerificationFailed;
use Cbox\WebhookSignature\ValueObjects\VerifiedWebhook;
use Cbox\WebhookSignature\ValueObjects\WebhookMessage;
use Closure;
use Illuminate\Http\Request;
use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\Response;

/**
 * Route middleware that refuses a delivery before it reaches the controller.
 *
 *     Route::post('/webhooks/github', GithubController::class)
 *         ->middleware('webhook.signature:github');
 *
 * Register it early. Anything that reads and rewrites the request body before this point
 * — a payload-normalising middleware, some request-logging packages — changes the bytes
 * the signature was computed over, and every delivery will then fail for reasons that
 * look nothing like the cause.
 *
 * The status code distinguishes whose fault the refusal is. A bad signature is the
 * caller's problem and gets 401. A missing secret is *our* problem, and answering 401
 * would tell the provider to stop retrying deliveries that were perfectly valid — so it
 * gets 500, which providers retry, giving you the chance to fix the configuration without
 * losing events.
 */
class VerifyWebhookSignature
{
    public function __construct(
        private readonly Webhooks $webhooks,
        private readonly ?LoggerInterface $logger = null,
    ) {}

    /**
     * @param  Closure(Request): Response  $next
     */
    public function handle(Request $request, Closure $next, string $endpoint): Response
    {
        try {
            $verified = $this->webhooks->verify($endpoint, WebhookMessage::fromRequest($request));
        } catch (SignatureVerificationFailed $e) {
            $this->logger?->warning('Refused a webhook delivery.', [
                'endpoint' => $endpoint,
                ...$e->context(),
            ]);

            return new Response(
                $e->reason->isConfigurationFault() ? 'Webhook verification is misconfigured.' : 'Invalid webhook signature.',
                $e->reason->isConfigurationFault() ? Response::HTTP_INTERNAL_SERVER_ERROR : Response::HTTP_UNAUTHORIZED,
            );
        }

        // Hand the proven payload to the controller so it never has to reach for the raw
        // request again — reading `$request->all()` after verification is how an
        // unverified body sneaks back into the flow.
        $request->attributes->set(VerifiedWebhook::REQUEST_ATTRIBUTE, $verified);

        return $next($request);
    }
}
