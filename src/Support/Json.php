<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\Support;

/**
 * Decoding a payload into an object shape, at the one boundary where an array is the
 * honest representation.
 *
 * The distinction that matters here is between a JSON *object* and a JSON *array*.
 * `json_decode($json, true)` collapses both to a PHP array, so `[1, 2, 3]` and
 * `{"a": 1}` come back indistinguishable in the type system while being entirely
 * different things to a caller looking up `$payload['event']`. Treating the first as an
 * object would type a list as a string-keyed map — a lie the rest of the code would then
 * rely on.
 */
class Json
{
    /**
     * The payload as a string-keyed map, or null when it is not a JSON object.
     *
     * @return array<string, mixed>|null
     */
    public static function object(string $json): ?array
    {
        if ($json === '') {
            return null;
        }

        $decoded = json_decode($json, true);

        if (! is_array($decoded)) {
            return null;
        }

        $object = [];

        foreach ($decoded as $key => $value) {
            if (! is_string($key)) {
                // A JSON array, or a mixed-key object PHP cannot represent faithfully.
                return null;
            }

            $object[$key] = $value;
        }

        return $object;
    }
}
