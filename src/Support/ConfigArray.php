<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\Support;

/**
 * Narrowing for values that arrive from configuration.
 *
 * `config()` returns `mixed`, and an operator can put anything in a config file. Rather
 * than asserting a shape the type system cannot see, this walks the value and keeps only
 * what actually matches — so an entry with a numeric key, or a scalar where a definition
 * belongs, is dropped at the boundary instead of surfacing as a type error somewhere
 * further in.
 *
 * Dropping is safe here because everything downstream is deny-by-default: a discarded
 * endpoint is an unknown endpoint, which throws.
 */
class ConfigArray
{
    /**
     * A configured value as a string-keyed map, or an empty map if it is not one.
     *
     * @return array<string, mixed>
     */
    public static function map(mixed $value): array
    {
        if (! is_array($value)) {
            return [];
        }

        $map = [];

        foreach ($value as $key => $item) {
            if (is_string($key)) {
                $map[$key] = $item;
            }
        }

        return $map;
    }

    /**
     * A configured value as a map of string-keyed maps — the shape of both the endpoint
     * list and the custom-scheme list.
     *
     * @return array<string, array<string, mixed>>
     */
    public static function mapOfMaps(mixed $value): array
    {
        $maps = [];

        foreach (self::map($value) as $key => $item) {
            if (is_array($item)) {
                $maps[$key] = self::map($item);
            }
        }

        return $maps;
    }
}
