<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\ValueObjects;

use Cbox\WebhookSignature\Support\Json;
use Illuminate\Http\Request;
use LogicException;

/**
 * Proof that a delivery was authentic, and the only way a verification succeeds.
 *
 * The type is the guarantee: a verifier either returns one of these or throws. There is
 * no boolean to ignore and no partially-trusted state, so a caller cannot accidentally
 * act on a payload that was never proven.
 */
readonly class VerifiedWebhook
{
    /**
     * @param  string|null  $signature  the signature that verified, as presented on the wire
     * @param  string|null  $eventId  the provider's own delivery id, when it sends one
     * @param  string|null  $secretId  the label of the secret that verified — the signal that tells you a rotation has landed
     */
    public function __construct(
        public string $scheme,
        public string $body,
        public ?int $timestamp = null,
        public ?string $signature = null,
        public ?string $eventId = null,
        public ?string $secretId = null,
    ) {}

    /**
     * A stable key for single-use enforcement.
     *
     * The provider's event id when there is one, since that is what stays constant across
     * the provider's own retries of the same event. Otherwise a digest of the signature
     * itself, which is unique per delivery for any scheme that binds a timestamp, and is
     * hashed rather than stored raw so the guard's store never holds signature material.
     */
    public function replayKey(): string
    {
        if ($this->eventId !== null && $this->eventId !== '') {
            return $this->scheme.':id:'.$this->eventId;
        }

        return $this->scheme.':sig:'.hash('sha256', (string) $this->signature);
    }

    /**
     * The verified payload as an array. Safe to decode here precisely because the bytes
     * have already been proven authentic — decoding first and verifying later is the
     * ordering that gets people breached.
     *
     * @return array<string, mixed>
     */
    public function json(): array
    {
        return Json::object($this->body) ?? [];
    }

    /**
     * The idempotency key for this delivery: the provider's own event id when it sends
     * one, otherwise null. Providers retry aggressively, so acting on this rather than
     * on arrival is what keeps a retried delivery from being processed twice.
     */
    public function idempotencyKey(): ?string
    {
        return $this->eventId;
    }

    /** The request attribute the middleware stashes the result under. */
    public const string REQUEST_ATTRIBUTE = 'cbox_verified_webhook';

    /**
     * Pull the verified result out of a request inside a controller, after the middleware
     * has run. Returns null when the route was not verified.
     *
     * Prefer {@see self::fromRequestOrFail()} unless you have a genuine reason to handle
     * the null: a controller that forgets to check it ends up treating an unverified
     * request as merely "no metadata available", which is the failure this package exists
     * to prevent.
     */
    public static function fromRequest(Request $request): ?self
    {
        $verified = $request->attributes->get(self::REQUEST_ATTRIBUTE);

        return $verified instanceof self ? $verified : null;
    }

    /**
     * The same, but refusing to return nothing.
     *
     * Null here has exactly one cause — the route is not behind the verification
     * middleware — and it is a wiring mistake rather than a runtime condition. Returning
     * null makes it a check a controller can forget; throwing makes it impossible to
     * proceed on an unverified request by omission.
     *
     * @throws LogicException when the route was never verified
     */
    public static function fromRequestOrFail(Request $request): self
    {
        return self::fromRequest($request) ?? throw new LogicException(
            'This request carries no verified webhook. The route is not behind the '
            .'webhook.signature middleware, or something cleared the request attribute — '
            .'either way the payload has not been proven authentic and must not be acted on.'
        );
    }
}
