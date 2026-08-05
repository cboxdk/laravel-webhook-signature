<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\ValueObjects;

use Illuminate\Http\Request;

/**
 * Everything a scheme is allowed to look at when verifying a delivery.
 *
 * The single most important property here is that `$body` is the **raw** bytes as they
 * arrived. A MAC is computed over bytes, so decoding JSON and re-encoding it — which is
 * what happens if you sign `$request->all()` instead of `$request->getContent()` — will
 * reorder keys, change unicode escaping, and drop whitespace, and the signature will
 * never match. This is the most common way webhook verification is gotten wrong.
 *
 * `$url` and `$formParameters` exist because not every provider signs the body: Twilio
 * signs the request URL concatenated with its sorted POST parameters. They are empty for
 * body-signing schemes.
 */
readonly class WebhookMessage
{
    /**
     * @param  array<string, string>  $formParameters  form fields, for schemes that sign parameters rather than the body
     */
    public function __construct(
        public string $body,
        public Headers $headers,
        public string $url = '',
        public array $formParameters = [],
    ) {}

    /**
     * @param  array<string, string|list<string|null>|null>  $headers
     * @param  array<string, string>  $formParameters
     */
    public static function make(
        string $body,
        array $headers = [],
        string $url = '',
        array $formParameters = [],
    ): self {
        return new self($body, new Headers($headers), $url, $formParameters);
    }

    /**
     * Build from an inbound request, reading the body as raw bytes.
     *
     * Note for the host: any middleware that consumes and rewrites the request body
     * before this point breaks verification for every scheme. Register the verification
     * middleware early, and keep the webhook route out of anything that mutates input.
     */
    public static function fromRequest(Request $request): self
    {
        $parameters = [];

        foreach ($request->request->all() as $key => $value) {
            if (is_string($value)) {
                $parameters[$key] = $value;
            } elseif (is_int($value) || is_float($value) || is_bool($value)) {
                $parameters[$key] = (string) $value;
            }
        }

        return new self(
            $request->getContent(),
            new Headers($request->headers->all()),
            $request->fullUrl(),
            $parameters,
        );
    }

    /**
     * The body decoded as a JSON object, or null when it is not one. Used by schemes
     * that carry their event id (or, for Mailgun, the signature itself) inside the
     * payload rather than in a header.
     *
     * @return array<string, mixed>|null
     */
    public function json(): ?array
    {
        if ($this->body === '') {
            return null;
        }

        $decoded = json_decode($this->body, true);

        if (! is_array($decoded)) {
            return null;
        }

        /** @var array<string, mixed> $decoded */
        return $decoded;
    }

    /**
     * @param  array<string, string>  $headers
     */
    public function withHeaders(array $headers): self
    {
        return new self($this->body, $this->headers->merge($headers), $this->url, $this->formParameters);
    }
}
