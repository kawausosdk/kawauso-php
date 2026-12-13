<?php

declare(strict_types=1);

namespace Kawauso\Sdk;

use InvalidArgumentException;
use JsonException;
use RuntimeException;

final class Webhooks
{
    public const DEFAULT_MAX_AGE_SECS = 300;
    public const MAX_BODY_BYTES = 2_097_152;

    private const VALID_EVENT_TYPES = [
        'payment_detected' => true,
        'payment_confirmed' => true,
        'payment_spendable' => true,
    ];

    private const VALID_SETTLEMENT_RAILS = [
        'native_xmr' => true,
        'private_usdc' => true,
        'universal_private' => true,
    ];

    /**
     * Compute lowercase hex HMAC-SHA256(secret, "{timestamp}.{rawBody}").
     */
    public static function signWebhook(int|string $timestamp, string $rawBody, string $secret): string
    {
        if ($secret === '') {
            throw new InvalidArgumentException('Webhook secret must not be empty.');
        }
        $ts = trim((string) $timestamp);
        if ($ts === '') {
            throw new InvalidArgumentException('Webhook timestamp must not be empty.');
        }

        return hash_hmac('sha256', $ts . '.' . $rawBody, $secret);
    }

    /**
     * Format an X-PrivacyPay-Signature header as t=<ts>,v1=<hex>.
     */
    public static function formatSignatureHeader(int|string $timestamp, string $signatureHex): string
    {
        return sprintf('t=%s,v1=%s', trim((string) $timestamp), strtolower(trim($signatureHex)));
    }

    /**
     * Parse either `t=<ts>,v1=<hex>` or bare hex into [?string $timestamp, string $signatureHex].
     *
     * @return array{0: ?string, 1: string}
     */
    public static function parseSignatureHeader(string $signatureHeader): array
    {
        $trimmed = trim($signatureHeader);
        if (!str_contains($trimmed, 'v1=')) {
            return [null, strtolower($trimmed)];
        }

        $parsedTs = null;
        $v1Sig = '';
        foreach (explode(',', $trimmed) as $part) {
            $item = trim($part);
            if (str_starts_with($item, 't=')) {
                $parsedTs = trim(substr($item, 2));
            } elseif (str_starts_with($item, 'v1=')) {
                $v1Sig = strtolower(trim(substr($item, 3)));
            }
        }

        return [$parsedTs, $v1Sig];
    }

    /**
     * Verify X-PrivacyPay-Signature in constant time using hash_equals with a default 300-second replay window.
     * Accepts either a raw hex digest or a structured `t=<ts>,v1=<hex>` header.
     * Pass `$maxAgeSecs = null` or `0` to disable freshness checks for historical test fixtures.
     */
    public static function verifyWebhookSignature(
        int|string $timestamp,
        string $rawBody,
        string $signatureHeader,
        string $secret,
        ?int $maxAgeSecs = self::DEFAULT_MAX_AGE_SECS,
        ?int $nowUnix = null,
    ): bool {
        $ts = trim((string) $timestamp);
        if ($secret === '' || $ts === '' || !ctype_digit($ts) || trim($signatureHeader) === '') {
            return false;
        }
        $tsInt = (int) $ts;
        if ($tsInt <= 0) {
            return false;
        }

        [$headerTs, $cleanedSig] = self::parseSignatureHeader($signatureHeader);
        if ($headerTs !== null && $headerTs !== $ts) {
            return false;
        }
        if ($cleanedSig === '') {
            return false;
        }

        if ($maxAgeSecs !== null && $maxAgeSecs > 0) {
            $now = $nowUnix ?? time();
            if (abs($now - $tsInt) > $maxAgeSecs) {
                return false;
            }
        }

        $expected = hash_hmac('sha256', $ts . '.' . $rawBody, $secret);
        return hash_equals($expected, $cleanedSig);
    }

    /**
     * One-call webhook request verifier: enforces 2 MiB payload cap, case-insensitively extracts
     * X-PrivacyPay-Timestamp and X-PrivacyPay-Signature, checks HMAC-SHA256 + replay window,
     * and validates the decoded PaymentWebhookEvent JSON payload.
     *
     * @param array<string, string|list<string>> $headers
     * @return array{
     *   event_id: string,
     *   event_type: string,
     *   swap_id: string,
     *   settlement_rail: string,
     *   asset: string,
     *   amount: string,
     *   confirmations: int,
     *   tx_hash: string,
     *   occurred_at_unix: int
     * }
     */
    public static function verifyRequest(
        string $rawBody,
        array $headers,
        string $secret,
        int $maxAgeSecs = self::DEFAULT_MAX_AGE_SECS,
        ?int $nowUnix = null,
    ): array {
        if (strlen($rawBody) > self::MAX_BODY_BYTES) {
            throw new RuntimeException(
                'Webhook payload exceeds maximum size of ' . self::MAX_BODY_BYTES . ' bytes.',
                413,
            );
        }

        $timestamp = self::extractHeaderCaseInsensitive($headers, 'X-PrivacyPay-Timestamp');
        $signature = self::extractHeaderCaseInsensitive($headers, 'X-PrivacyPay-Signature');
        if ($timestamp === null || $signature === null) {
            throw new RuntimeException(
                'Missing X-PrivacyPay-Timestamp or X-PrivacyPay-Signature header.',
                401,
            );
        }

        if (!self::verifyWebhookSignature($timestamp, $rawBody, $signature, $secret, $maxAgeSecs, $nowUnix)) {
            throw new RuntimeException(
                'Invalid webhook signature or timestamp outside replay window.',
                401,
            );
        }

        try {
            $decoded = json_decode($rawBody, true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw new InvalidArgumentException('Malformed webhook JSON payload.', 400, $e);
        }

        if (!is_array($decoded)) {
            throw new InvalidArgumentException('Webhook payload must be a JSON object.', 400);
        }

        $eventId = self::requireStringField($decoded, 'event_id');
        $eventType = self::requireStringField($decoded, 'event_type');
        if (!isset(self::VALID_EVENT_TYPES[$eventType])) {
            throw new InvalidArgumentException("Unsupported webhook event_type: {$eventType}", 400);
        }
        $swapId = self::requireStringField($decoded, 'swap_id');
        $settlementRail = self::requireStringField($decoded, 'settlement_rail');
        if (!isset(self::VALID_SETTLEMENT_RAILS[$settlementRail])) {
            throw new InvalidArgumentException("Unsupported webhook settlement_rail: {$settlementRail}", 400);
        }
        $asset = self::requireStringField($decoded, 'asset');
        $amount = self::requireStringField($decoded, 'amount');
        $confirmations = self::requireNonNegIntField($decoded, 'confirmations');
        $txHash = self::requireStringField($decoded, 'tx_hash', true);
        $occurredAtUnix = self::requireNonNegIntField($decoded, 'occurred_at_unix');

        return [
            'event_id' => $eventId,
            'event_type' => $eventType,
            'swap_id' => $swapId,
            'settlement_rail' => $settlementRail,
            'asset' => $asset,
            'amount' => $amount,
            'confirmations' => $confirmations,
            'tx_hash' => $txHash,
            'occurred_at_unix' => $occurredAtUnix,
        ];
    }

    /**
     * @param array<string, mixed> $headers
     */
    private static function extractHeaderCaseInsensitive(array $headers, string $target): ?string
    {
        $lower = strtolower($target);
        $found = null;
        foreach ($headers as $key => $val) {
            if (!is_string($key) || strtolower($key) !== $lower) {
                continue;
            }
            if ($found !== null) {
                return null;
            }
            if (is_array($val)) {
                if (count($val) !== 1 || !is_string($val[0] ?? null)) {
                    return null;
                }
                $candidate = trim($val[0]);
            } elseif (is_string($val)) {
                $candidate = trim($val);
            } else {
                return null;
            }
            if ($candidate !== '') {
                $found = $candidate;
            }
        }
        return $found;
    }

    /**
     * @param array<string, mixed> $payload
     */
    private static function requireStringField(array $payload, string $field, bool $allowEmpty = false): string
    {
        $val = $payload[$field] ?? null;
        if (!is_string($val) || (!$allowEmpty && trim($val) === '')) {
            throw new InvalidArgumentException("Webhook event field '{$field}' must be a valid string.", 400);
        }
        return $val;
    }

    /**
     * @param array<string, mixed> $payload
     */
    private static function requireNonNegIntField(array $payload, string $field): int
    {
        $val = $payload[$field] ?? null;
        if (!is_int($val) || $val < 0) {
            throw new InvalidArgumentException("Webhook event field '{$field}' must be a non-negative integer.", 400);
        }
        return $val;
    }
}
