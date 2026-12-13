<?php

declare(strict_types=1);

namespace Kawauso\Sdk;

use CurlHandle;
use InvalidArgumentException;

final class Integrity
{
    public const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;
    public const DEFAULT_NETWORK_REALM = Blake3::KAWAUSO_NETWORK_REALM;

    private const ED25519_PK_HEX_LEN = 64;
    private const MLDSA65_PK_HEX_LEN = 3904;
    private const HYBRID_SIG_HEX_LEN = 6746;
    private const SHA256_HEX_LEN = 64;
    private const SEV_SNP_REPORT_MIN_LEN = 1184;
    private const TDX_QUOTE_MIN_LEN = 1020;
    private const TDX_TEE_TYPE = 0x00000081;
    private const MIN_NONCE_BYTES = 16;
    private const MAX_NONCE_BYTES = 64;

    private static function normalizeHex(string $raw): string
    {
        $trimmed = strtolower(trim($raw));
        return str_starts_with($trimmed, '0x') ? substr($trimmed, 2) : $trimmed;
    }

    private static function decodeExactHex(mixed $raw, int $expectedBytes): ?string
    {
        if (!is_string($raw)) {
            return null;
        }
        $clean = self::normalizeHex($raw);
        if (strlen($clean) !== $expectedBytes * 2 || !ctype_xdigit($clean)) {
            return null;
        }
        $decoded = hex2bin($clean);
        return $decoded === false ? null : $decoded;
    }

    /**
     * Validate base URL scheme: permits https://, http://*.onion, or explicit loopback http://.
     */
    public static function validateBaseUrl(string $baseUrl, bool $allowLoopback = true): string
    {
        $trimmed = rtrim(trim($baseUrl), '/');
        $parts = parse_url($trimmed);
        if (!is_array($parts)) {
            throw new InvalidArgumentException("Invalid baseUrl: {$baseUrl}");
        }
        $scheme = strtolower((string) ($parts['scheme'] ?? ''));
        $host = strtolower((string) ($parts['host'] ?? ''));
        if ($host === '') {
            throw new InvalidArgumentException("Invalid baseUrl (missing host): {$baseUrl}");
        }
        if ($scheme === 'https') {
            return $trimmed;
        }
        if ($scheme === 'http') {
            $isOnion = str_ends_with($host, '.onion');
            $isLoopback = $host === '127.0.0.1' || $host === 'localhost' || $host === '::1' || $host === '[::1]';
            if ($isOnion || ($allowLoopback && $isLoopback)) {
                return $trimmed;
            }
            throw new InvalidArgumentException("Unsupported http:// host {$host} (only .onion or loopback permitted).");
        }
        throw new InvalidArgumentException("Unsupported URL scheme {$scheme} (expected https:// or http://*.onion).");
    }

    /**
     * Validate Tor SOCKS5h proxy URL: requires socks5h:// with host and port (no local DNS leaks).
     */
    public static function validateTorSocks5Proxy(string $proxyUrl): string
    {
        $trimmed = trim($proxyUrl);
        $parts = parse_url($trimmed);
        if (!is_array($parts)) {
            throw new InvalidArgumentException("Invalid torSocks5Proxy URL: {$proxyUrl}");
        }
        $scheme = strtolower((string) ($parts['scheme'] ?? ''));
        if ($scheme !== 'socks5h') {
            throw new InvalidArgumentException('torSocks5Proxy must use socks5h:// scheme to prevent DNS leaks.');
        }
        $host = (string) ($parts['host'] ?? '');
        $port = $parts['port'] ?? null;
        if ($host === '' || !is_int($port) || $port < 1 || $port > 65535) {
            throw new InvalidArgumentException('torSocks5Proxy must include a valid host and port.');
        }
        return $trimmed;
    }

    /**
     * Apply protocol allowlist, 2 MiB bounded body read, and optional Tor SOCKS5h proxy to a cURL handle.
     */
    public static function applyCurlSecurityOptions(
        CurlHandle $ch,
        ?string $torSocks5Proxy,
        string &$buffer,
        bool &$overflowed,
        int $maxBytes = self::MAX_RESPONSE_BYTES,
    ): void {
        $opts = [
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS => 0,
            CURLOPT_MAXFILESIZE => $maxBytes,
            CURLOPT_WRITEFUNCTION => static function ($curl, string $chunk) use (&$buffer, &$overflowed, $maxBytes): int {
                $len = strlen($chunk);
                if (strlen($buffer) + $len > $maxBytes) {
                    $overflowed = true;
                    return 0;
                }
                $buffer .= $chunk;
                return $len;
            },
        ];
        if (defined('CURLOPT_PROTOCOLS_STR')) {
            $opts[CURLOPT_PROTOCOLS_STR] = 'http,https';
        } elseif (defined('CURLOPT_PROTOCOLS') && defined('CURLPROTO_HTTP') && defined('CURLPROTO_HTTPS')) {
            $opts[CURLOPT_PROTOCOLS] = CURLPROTO_HTTP | CURLPROTO_HTTPS;
        }
        if (defined('CURLOPT_REDIR_PROTOCOLS_STR')) {
            $opts[CURLOPT_REDIR_PROTOCOLS_STR] = 'http,https';
        }
        if ($torSocks5Proxy !== null && trim($torSocks5Proxy) !== '') {
            $validatedProxy = self::validateTorSocks5Proxy($torSocks5Proxy);
            $opts[CURLOPT_PROXY] = $validatedProxy;
            $opts[CURLOPT_PROXYTYPE] = CURLPROXY_SOCKS5_HOSTNAME;
        }
        curl_setopt_array($ch, $opts);
    }

    /**
     * Decode `quote_b64` and validate hardware quote structural offsets, debug flags, and signature bytes.
     *
     * @return array{ok: true, raw: string, report_data: string, measurement: string}|array{ok: false, reason: string}
     */
    public static function parseAndValidateTeeQuote(mixed $kind, mixed $quoteB64): array
    {
        if ($kind !== 'amd_sev_snp' && $kind !== 'intel_tdx') {
            return ['ok' => false, 'reason' => "TEE kind 'none' or unknown is not allowed when tee is present"];
        }
        if (!is_string($quoteB64)) {
            return ['ok' => false, 'reason' => 'invalid TEE quote_b64 base64 encoding'];
        }
        $clean = trim($quoteB64);
        if ($clean === '' || (strlen($clean) % 4) !== 0 || preg_match('/^[A-Za-z0-9+\/]+={0,2}$/', $clean) !== 1) {
            return ['ok' => false, 'reason' => 'invalid TEE quote_b64 base64 encoding'];
        }
        $raw = base64_decode($clean, true);
        if ($raw === false) {
            return ['ok' => false, 'reason' => 'invalid TEE quote_b64 base64 encoding'];
        }

        if ($kind === 'amd_sev_snp') {
            $len = strlen($raw);
            if ($len < self::SEV_SNP_REPORT_MIN_LEN) {
                return ['ok' => false, 'reason' => "invalid AMD SEV-SNP report length ({$len} < " . self::SEV_SNP_REPORT_MIN_LEN . ')'];
            }
            $verUnpacked = unpack('Vver', substr($raw, 0, 4));
            $version = is_array($verUnpacked) ? (int) $verUnpacked['ver'] : -1;
            if ($version !== 2) {
                return ['ok' => false, 'reason' => "unsupported AMD SEV-SNP report version ({$version}, expected 2)"];
            }
            // Policy u64 LE at 0x08..0x10; bit 19 (DEBUG) is byte 0x0A bit 3 (0x08).
            if ((ord($raw[0x0A]) & 0x08) !== 0) {
                return ['ok' => false, 'reason' => 'AMD SEV-SNP debug policy bit must be 0'];
            }
            $sigR = substr($raw, 0x2A0, 0x48);
            $sigS = substr($raw, 0x2E8, 0x48);
            if (trim($sigR, "\x00") === '' || trim($sigS, "\x00") === '') {
                return ['ok' => false, 'reason' => 'AMD SEV-SNP report signature bytes missing'];
            }
            return [
                'ok' => true,
                'raw' => $raw,
                'report_data' => substr($raw, 0x50, 32),
                'measurement' => substr($raw, 0x90, 48),
            ];
        }

        // intel_tdx (DCAP Quote v4)
        $len = strlen($raw);
        if ($len < self::TDX_QUOTE_MIN_LEN) {
            return ['ok' => false, 'reason' => "invalid Intel TDX quote length ({$len} < " . self::TDX_QUOTE_MIN_LEN . ')'];
        }
        $verUnpacked = unpack('vver', substr($raw, 0, 2));
        $typeUnpacked = unpack('Vtype', substr($raw, 4, 4));
        $version = is_array($verUnpacked) ? (int) $verUnpacked['ver'] : -1;
        $teeType = is_array($typeUnpacked) ? (int) $typeUnpacked['type'] : -1;
        if ($version !== 4 || $teeType !== self::TDX_TEE_TYPE) {
            return ['ok' => false, 'reason' => 'invalid Intel TDX quote header (expected version=4, tee_type=0x81)'];
        }
        // td_attributes u64 LE at 168..176; debug bit 0 is byte 168 bit 0.
        if ((ord($raw[168]) & 0x01) !== 0) {
            return ['ok' => false, 'reason' => 'Intel TDX debug attribute bit must be 0'];
        }
        $sigLenUnpacked = unpack('Vlen', substr($raw, 632, 4));
        $sigLen = is_array($sigLenUnpacked) ? (int) $sigLenUnpacked['len'] : 0;
        if ($sigLen < 64 || $len < (636 + $sigLen)) {
            return ['ok' => false, 'reason' => 'truncated Intel TDX quote signature'];
        }
        $sigBytes = substr($raw, 636, $sigLen);
        if (trim($sigBytes, "\x00") === '') {
            return ['ok' => false, 'reason' => 'Intel TDX quote signature bytes missing'];
        }
        return [
            'ok' => true,
            'raw' => $raw,
            'measurement' => substr($raw, 184, 48),
            'report_data' => substr($raw, 568, 32),
        ];
    }

    /**
     * Challenge GET /v1/node/attestation?nonce=<hex> before trusting a community node.
     *
     * @param list<string> $approvedBinaryHashes
     * @param array{
     *   nonceHex?: string,
     *   allowUnpinnedBinaryHash?: bool,
     *   expectedRealm?: string,
     *   requireTee?: bool,
     *   approvedTeeMeasurements?: list<string>,
     *   requireNoStoreCacheControl?: bool,
     *   torSocks5Proxy?: ?string,
     *   ed25519Verifier?: callable(string, string, string): bool,
     *   mldsa65Verifier?: callable(string, string, string): bool,
     *   teeSignatureVerifier?: callable(string, string, string, string): bool,
     *   allowUnverifiedCrypto?: bool,
     *   timeoutSecs?: int
     * } $options
     * @return array<string, mixed>
     */
    public static function verifyNodeBeforeUse(
        string $baseUrl,
        array $approvedBinaryHashes,
        array $options = [],
    ): array {
        $nonce = isset($options['nonceHex']) && trim((string) $options['nonceHex']) !== ''
            ? self::normalizeHex((string) $options['nonceHex'])
            : bin2hex(random_bytes(32));

        try {
            $cleanBase = self::validateBaseUrl($baseUrl, true);
        } catch (InvalidArgumentException $e) {
            return [
                'ok' => false,
                'base_url' => rtrim($baseUrl, '/'),
                'nonce' => $nonce,
                'tracking_headers_detected' => [],
                'reasons' => [$e->getMessage()],
            ];
        }

        $nonceBytes = ctype_xdigit($nonce) && (strlen($nonce) % 2 === 0) ? hex2bin($nonce) : false;
        if ($nonceBytes === false || strlen($nonceBytes) < self::MIN_NONCE_BYTES || strlen($nonceBytes) > self::MAX_NONCE_BYTES) {
            return [
                'ok' => false,
                'base_url' => $cleanBase,
                'nonce' => $nonce,
                'tracking_headers_detected' => [],
                'reasons' => ['nonce must be 16..=64 bytes of hex'],
            ];
        }

        $approvedSet = [];
        foreach ($approvedBinaryHashes as $h) {
            $norm = self::normalizeHex((string) $h);
            if ($norm !== '') {
                $approvedSet[$norm] = true;
            }
        }
        $allowUnpinned = ($options['allowUnpinnedBinaryHash'] ?? false) === true;
        if ($approvedSet === [] && !$allowUnpinned) {
            return [
                'ok' => false,
                'base_url' => $cleanBase,
                'nonce' => $nonce,
                'tracking_headers_detected' => [],
                'reasons' => ['approvedBinaryHashes allowlist is empty'],
            ];
        }

        $expectedRealm = trim((string) ($options['expectedRealm'] ?? self::DEFAULT_NETWORK_REALM));
        if ($expectedRealm === '') {
            $expectedRealm = self::DEFAULT_NETWORK_REALM;
        }

        $url = $cleanBase . '/v1/node/attestation?nonce=' . rawurlencode($nonce);
        $timeout = (int) ($options['timeoutSecs'] ?? 8);
        $responseHeaders = [];
        $rawBody = '';
        $overflowed = false;

        $ch = curl_init($url);
        if ($ch === false) {
            return [
                'ok' => false,
                'base_url' => $cleanBase,
                'nonce' => $nonce,
                'tracking_headers_detected' => [],
                'reasons' => ['failed to initialize cURL handle'],
            ];
        }

        curl_setopt_array($ch, [
            CURLOPT_TIMEOUT => $timeout,
            CURLOPT_HTTPHEADER => ['Accept: application/json', 'Cache-Control: no-store'],
            CURLOPT_HEADERFUNCTION => static function ($curl, string $line) use (&$responseHeaders): int {
                $parts = explode(':', $line, 2);
                if (count($parts) === 2) {
                    $responseHeaders[strtolower(trim($parts[0]))] = trim($parts[1]);
                }
                return strlen($line);
            },
        ]);

        try {
            $proxy = isset($options['torSocks5Proxy']) ? (string) $options['torSocks5Proxy'] : null;
            self::applyCurlSecurityOptions($ch, $proxy, $rawBody, $overflowed, self::MAX_RESPONSE_BYTES);
        } catch (InvalidArgumentException $e) {
            curl_close($ch);
            return [
                'ok' => false,
                'base_url' => $cleanBase,
                'nonce' => $nonce,
                'tracking_headers_detected' => [],
                'reasons' => [$e->getMessage()],
            ];
        }

        $execOk = curl_exec($ch);
        $curlErr = curl_error($ch);
        $statusCode = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if ($overflowed) {
            return [
                'ok' => false,
                'base_url' => $cleanBase,
                'nonce' => $nonce,
                'tracking_headers_detected' => [],
                'reasons' => ['attestation response exceeded 2 MiB maximum size'],
            ];
        }
        if ($execOk === false) {
            return [
                'ok' => false,
                'base_url' => $cleanBase,
                'nonce' => $nonce,
                'tracking_headers_detected' => [],
                'reasons' => ['attestation request failed: ' . $curlErr],
            ];
        }

        $reasons = [];
        $tracking = [];
        foreach (['set-cookie', 'etag'] as $forbidden) {
            if (array_key_exists($forbidden, $responseHeaders)) {
                $tracking[] = $forbidden;
                $reasons[] = "forbidden tracking header present: {$forbidden}";
            }
        }
        if (($options['requireNoStoreCacheControl'] ?? true) === true) {
            $cc = strtolower($responseHeaders['cache-control'] ?? '');
            if (!str_contains($cc, 'no-store')) {
                $reasons[] = 'missing Cache-Control: no-store header';
            }
        }
        if ($statusCode >= 300 && $statusCode < 400) {
            $reasons[] = "HTTP redirects are disabled (attestation endpoint returned HTTP {$statusCode})";
            return [
                'ok' => false,
                'base_url' => $cleanBase,
                'nonce' => $nonce,
                'tracking_headers_detected' => $tracking,
                'reasons' => $reasons,
            ];
        }
        if ($statusCode < 200 || $statusCode >= 300) {
            $reasons[] = "attestation endpoint returned HTTP {$statusCode}";
            return [
                'ok' => false,
                'base_url' => $cleanBase,
                'nonce' => $nonce,
                'tracking_headers_detected' => $tracking,
                'reasons' => $reasons,
            ];
        }

        $att = json_decode($rawBody, true);
        if (!is_array($att)) {
            $reasons[] = 'invalid JSON attestation body';
            return [
                'ok' => false,
                'base_url' => $cleanBase,
                'nonce' => $nonce,
                'tracking_headers_detected' => $tracking,
                'reasons' => $reasons,
            ];
        }

        $claimedRealm = is_string($att['network_realm'] ?? null) ? trim($att['network_realm']) : '';
        if ($claimedRealm === '' || $claimedRealm !== $expectedRealm) {
            $reasons[] = "network_realm mismatch (expected {$expectedRealm}, got " . ($claimedRealm !== '' ? $claimedRealm : '<missing>') . ')';
        }
        if (!is_string($att['nonce'] ?? null) || self::normalizeHex($att['nonce']) !== $nonce) {
            $reasons[] = 'attestation nonce echo mismatch';
        }
        $binarySha = is_string($att['binary_sha256'] ?? null) ? self::normalizeHex($att['binary_sha256']) : '';
        $binBytes = self::decodeExactHex($binarySha, 32);
        if ($binBytes === null) {
            $reasons[] = 'invalid binary_sha256 hex';
        } elseif ($approvedSet !== [] && !isset($approvedSet[$binarySha])) {
            $reasons[] = 'binary_sha256 is not in the approved release allowlist';
        }
        if (($att['landlock_active'] ?? null) !== true) {
            $reasons[] = 'landlock_active must be true';
        }
        if (($att['seccomp_active'] ?? null) !== true) {
            $reasons[] = 'seccomp_active must be true';
        }
        if (($att['ram_only'] ?? null) !== true) {
            $reasons[] = 'ram_only must be true';
        }

        $edPkBytes = self::decodeExactHex($att['pubkey_ed25519'] ?? null, intdiv(self::ED25519_PK_HEX_LEN, 2));
        if ($edPkBytes === null) {
            $reasons[] = 'invalid pubkey_ed25519 hex';
        }
        $mlPkBytes = self::decodeExactHex($att['pubkey_mldsa65'] ?? null, intdiv(self::MLDSA65_PK_HEX_LEN, 2));
        if ($mlPkBytes === null) {
            $reasons[] = 'invalid pubkey_mldsa65 hex';
        }
        $sigBytes = self::decodeExactHex($att['signature_hybrid'] ?? null, intdiv(self::HYBRID_SIG_HEX_LEN, 2));
        if ($sigBytes === null) {
            $reasons[] = 'invalid signature_hybrid hex';
        }

        $releaseVersion = is_string($att['release_version'] ?? null) ? $att['release_version'] : null;
        if ($releaseVersion === null) {
            $reasons[] = 'invalid release_version';
        }
        $tee = $att['tee'] ?? null;
        $teeValidForDigest = $tee === null || is_array($tee);
        if (!$teeValidForDigest) {
            $reasons[] = 'invalid tee attestation object';
        }

        if (
            $claimedRealm !== ''
            && $releaseVersion !== null
            && $binBytes !== null
            && $edPkBytes !== null
            && $mlPkBytes !== null
            && $sigBytes !== null
            && $teeValidForDigest
        ) {
            $digest = null;
            try {
                $digest = Blake3::attestationSigningDigestForRealm(
                    $claimedRealm,
                    $nonceBytes,
                    $releaseVersion,
                    $binBytes,
                    ($att['landlock_active'] ?? null) === true,
                    ($att['seccomp_active'] ?? null) === true,
                    ($att['ram_only'] ?? null) === true,
                    is_array($tee) ? $tee : null,
                );
            } catch (InvalidArgumentException $e) {
                $reasons[] = $e->getMessage();
            }
            if ($digest !== null) {
                $edSig = substr($sigBytes, 0, 64);
                $mlSig = substr($sigBytes, 64);

                $edVerifier = $options['ed25519Verifier'] ?? null;
                if (is_callable($edVerifier)) {
                    if ($edVerifier($edPkBytes, $digest, $edSig) !== true) {
                        $reasons[] = 'invalid Ed25519 attestation signature';
                    }
                } elseif (function_exists('sodium_crypto_sign_verify_detached')) {
                    try {
                        if (!sodium_crypto_sign_verify_detached($edSig, $digest, $edPkBytes)) {
                            $reasons[] = 'invalid Ed25519 attestation signature';
                        }
                    } catch (\Throwable) {
                        $reasons[] = 'invalid Ed25519 attestation signature';
                    }
                } elseif (($options['allowUnverifiedCrypto'] ?? false) !== true) {
                    $reasons[] = 'Ed25519 verifier unavailable (enable ext-sodium or provide ed25519Verifier)';
                }

                $mlVerifier = $options['mldsa65Verifier'] ?? null;
                if (is_callable($mlVerifier)) {
                    if ($mlVerifier($mlPkBytes, $digest, $mlSig) !== true) {
                        $reasons[] = 'invalid ML-DSA-65 attestation signature';
                    }
                } elseif (($options['allowUnverifiedCrypto'] ?? false) !== true) {
                    $reasons[] = 'ML-DSA-65 verifier unavailable';
                }
            }
        }

        if ($tee === null) {
            if (($options['requireTee'] ?? false) === true) {
                $reasons[] = 'hardware TEE attestation required';
            }
        } elseif (is_array($tee)) {
            $parsedQuote = self::parseAndValidateTeeQuote($tee['kind'] ?? null, $tee['quote_b64'] ?? null);
            if ($parsedQuote['ok'] !== true) {
                $reasons[] = $parsedQuote['reason'];
            } else {
                $measurement = is_string($tee['measurement_hex'] ?? null) ? trim($tee['measurement_hex']) : '';
                $rdBytes = self::decodeExactHex($tee['report_data_hex'] ?? null, 32);
                if ($rdBytes === null) {
                    $reasons[] = 'invalid TEE report_data_hex';
                } else {
                    if (!hash_equals($parsedQuote['report_data'], $rdBytes)) {
                        $reasons[] = 'TEE quote embedded report_data does not match report_data_hex';
                    }
                    if ($edPkBytes !== null && $mlPkBytes !== null && $binBytes !== null) {
                        $expectedRd = Blake3::expectedTeeReportData($edPkBytes, $mlPkBytes, $binBytes);
                        if (!hash_equals($expectedRd, $rdBytes) || !hash_equals($expectedRd, $parsedQuote['report_data'])) {
                            $reasons[] = 'TEE report_data_hex binding mismatch';
                        }
                    }
                }

                $mBytes = self::decodeExactHex($measurement, 48);
                if ($mBytes === null) {
                    $reasons[] = 'invalid TEE measurement_hex (expected 48 bytes)';
                } elseif (!hash_equals($parsedQuote['measurement'], $mBytes)) {
                    $reasons[] = 'TEE quote embedded measurement does not match measurement_hex';
                }

                if (isset($options['approvedTeeMeasurements']) && is_array($options['approvedTeeMeasurements'])) {
                    $allowedTee = [];
                    foreach ($options['approvedTeeMeasurements'] as $m) {
                        $norm = self::normalizeHex((string) $m);
                        if ($norm !== '') {
                            $allowedTee[$norm] = true;
                        }
                    }
                    if (!isset($allowedTee[self::normalizeHex($measurement)])) {
                        $reasons[] = 'TEE measurement_hex is not allowlisted';
                    }
                }

                $teeSigVerifier = $options['teeSignatureVerifier'] ?? null;
                if (is_callable($teeSigVerifier)) {
                    try {
                        $teeSigOk = $teeSigVerifier(
                            (string) $tee['kind'],
                            $parsedQuote['raw'],
                            $parsedQuote['measurement'],
                            $parsedQuote['report_data'],
                        ) === true;
                    } catch (\Throwable) {
                        $teeSigOk = false;
                    }
                    if (!$teeSigOk) {
                        $reasons[] = 'invalid TEE hardware quote signature';
                    }
                } elseif (($options['requireTee'] ?? false) === true && ($options['allowUnverifiedCrypto'] ?? false) !== true) {
                    $reasons[] = 'TEE hardware signature verifier required when requireTee=true';
                }
            }
        }

        return [
            'ok' => $reasons === [],
            'base_url' => $cleanBase,
            'nonce' => $nonce,
            'network_realm' => $claimedRealm !== '' ? $claimedRealm : null,
            'release_version' => is_string($att['release_version'] ?? null) ? $att['release_version'] : null,
            'binary_sha256' => $binarySha,
            'tracking_headers_detected' => $tracking,
            'reasons' => $reasons,
            'attestation' => $att,
        ];
    }
}
