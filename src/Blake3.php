<?php

declare(strict_types=1);

namespace Kawauso\Sdk;

use InvalidArgumentException;

/**
 * Pure zero-dependency BLAKE3-256 and Kawauso attestation digest derivation.
 */
final class Blake3
{
    public const KAWAUSO_NETWORK_REALM = 'kawauso-mainnet-v1';

    private const NODE_ATTEST_DOMAIN = "kawauso.node_attest.v2\0";
    private const REALM_DOMAIN_PREFIX = "kawauso.realm.v1\0";
    private const TEE_BIND_DOMAIN = "kawauso.tee_bind.v1\0";

    /** @var list<int> */
    private const IV = [
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
        0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
    ];

    /** @var list<int> */
    private const MSG_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

    private const CHUNK_START = 1;
    private const CHUNK_END = 2;
    private const PARENT = 4;
    private const ROOT = 8;

    private static function rotr32(int $x, int $n): int
    {
        $u = $x & 0xFFFFFFFF;
        $right = ($u >> $n) & ((1 << (32 - $n)) - 1);
        $left = ($u << (32 - $n)) & 0xFFFFFFFF;
        return ($right | $left) & 0xFFFFFFFF;
    }

    /**
     * @param list<int> $s
     */
    private static function g(array &$s, int $a, int $b, int $c, int $d, int $mx, int $my): void
    {
        $s[$a] = ($s[$a] + $s[$b] + $mx) & 0xFFFFFFFF;
        $s[$d] = self::rotr32($s[$d] ^ $s[$a], 16);
        $s[$c] = ($s[$c] + $s[$d]) & 0xFFFFFFFF;
        $s[$b] = self::rotr32($s[$b] ^ $s[$c], 12);
        $s[$a] = ($s[$a] + $s[$b] + $my) & 0xFFFFFFFF;
        $s[$d] = self::rotr32($s[$d] ^ $s[$a], 8);
        $s[$c] = ($s[$c] + $s[$d]) & 0xFFFFFFFF;
        $s[$b] = self::rotr32($s[$b] ^ $s[$c], 7);
    }

    /**
     * @param list<int> $cv
     * @param list<int> $blockWords
     * @return list<int>
     */
    private static function compress(
        array $cv,
        array $blockWords,
        int $counter,
        int $blockLen,
        int $flags,
    ): array {
        $s = [
            $cv[0], $cv[1], $cv[2], $cv[3], $cv[4], $cv[5], $cv[6], $cv[7],
            self::IV[0], self::IV[1], self::IV[2], self::IV[3],
            $counter & 0xFFFFFFFF,
            ($counter >> 32) & 0xFFFFFFFF,
            $blockLen & 0xFFFFFFFF,
            $flags & 0xFFFFFFFF,
        ];
        $m = $blockWords;
        for ($round = 0; $round < 7; $round++) {
            self::g($s, 0, 4, 8, 12, $m[0], $m[1]);
            self::g($s, 1, 5, 9, 13, $m[2], $m[3]);
            self::g($s, 2, 6, 10, 14, $m[4], $m[5]);
            self::g($s, 3, 7, 11, 15, $m[6], $m[7]);
            self::g($s, 0, 5, 10, 15, $m[8], $m[9]);
            self::g($s, 1, 6, 11, 12, $m[10], $m[11]);
            self::g($s, 2, 7, 8, 13, $m[12], $m[13]);
            self::g($s, 3, 4, 9, 14, $m[14], $m[15]);
            if ($round < 6) {
                $next = [];
                for ($i = 0; $i < 16; $i++) {
                    $next[] = $m[self::MSG_PERM[$i]];
                }
                $m = $next;
            }
        }
        for ($i = 0; $i < 8; $i++) {
            $s[$i] = ($s[$i] ^ $s[$i + 8]) & 0xFFFFFFFF;
            $s[$i + 8] = ($s[$i + 8] ^ $cv[$i]) & 0xFFFFFFFF;
        }
        return $s;
    }

    /**
     * @return list<int>
     */
    private static function blockWords(string $block): array
    {
        $padded = str_pad($block, 64, "\0");
        /** @var array<int, int>|false $unpacked */
        $unpacked = unpack('V16', $padded);
        if ($unpacked === false) {
            return array_fill(0, 16, 0);
        }
        return array_values($unpacked);
    }

    /**
     * @return list<int>
     */
    private static function hashChunk(string $chunk, int $counter, bool $isSingleRoot): array
    {
        $cv = self::IV;
        $chunkLen = strlen($chunk);
        $totalBlocks = max(1, intdiv($chunkLen + 63, 64));
        for ($b = 0; $b < $totalBlocks; $b++) {
            $sub = substr($chunk, $b * 64, 64);
            $flags = 0;
            if ($b === 0) {
                $flags |= self::CHUNK_START;
            }
            if ($b === $totalBlocks - 1) {
                $flags |= self::CHUNK_END;
                if ($isSingleRoot) {
                    $flags |= self::ROOT;
                }
            }
            $state = self::compress($cv, self::blockWords($sub), $counter, strlen($sub), $flags);
            $cv = array_slice($state, 0, 8);
        }
        return $cv;
    }

    /**
     * Compute the standard 32-byte raw BLAKE3-256 digest of `$data`.
     */
    public static function hash(string $data): string
    {
        $len = strlen($data);
        if ($len <= 1024) {
            $cv = self::hashChunk($data, 0, true);
            return pack('V8', $cv[0], $cv[1], $cv[2], $cv[3], $cv[4], $cv[5], $cv[6], $cv[7]);
        }

        /** @var list<list<int>> $stack */
        $stack = [];
        $totalChunks = intdiv($len + 1023, 1024);
        for ($c = 0; $c < $totalChunks - 1; $c++) {
            $cv = self::hashChunk(substr($data, $c * 1024, 1024), $c, false);
            $completed = $c + 1;
            while (($completed & 1) === 0) {
                $left = array_pop($stack);
                $state = self::compress(self::IV, array_merge($left, $cv), 0, 64, self::PARENT);
                $cv = array_slice($state, 0, 8);
                $completed >>= 1;
            }
            $stack[] = $cv;
        }

        $lastStart = ($totalChunks - 1) * 1024;
        $right = self::hashChunk(substr($data, $lastStart), $totalChunks - 1, false);
        while (count($stack) > 1) {
            $left = array_pop($stack);
            $state = self::compress(self::IV, array_merge($left, $right), 0, 64, self::PARENT);
            $right = array_slice($state, 0, 8);
        }
        $left = array_pop($stack);
        $rootState = self::compress(self::IV, array_merge($left, $right), 0, 64, self::PARENT | self::ROOT);
        $root = array_slice($rootState, 0, 8);
        return pack('V8', $root[0], $root[1], $root[2], $root[3], $root[4], $root[5], $root[6], $root[7]);
    }

    /**
     * Matches Rust crates/p2p-discovery/src/realm.rs::realm_domain_tag.
     */
    public static function realmDomainTag(string $scope, string $networkRealm): string
    {
        return self::REALM_DOMAIN_PREFIX . $scope . "\0" . trim($networkRealm) . "\0";
    }

    private static function encodeLenPrefixed(string $bytes): string
    {
        $len = strlen($bytes);
        if ($len > 0xFFFFFFFF) {
            $len = 0xFFFFFFFF;
        }
        return pack('N', $len) . $bytes;
    }

    private static function teeKindByte(mixed $kind): int
    {
        return match ($kind) {
            'none' => 0,
            'amd_sev_snp' => 1,
            'intel_tdx' => 2,
            default => throw new InvalidArgumentException('Unsupported TEE kind.'),
        };
    }

    /**
     * Matches Rust crates/relay-node/src/attestation_digest.rs::attestation_signing_digest_for_realm.
     *
     * @param array<string, mixed>|null $tee
     */
    public static function attestationSigningDigestForRealm(
        string $networkRealm,
        string $nonceBytes,
        string $releaseVersion,
        string $binarySha256Bytes,
        bool $landlockActive,
        bool $seccompActive,
        bool $ramOnly,
        ?array $tee = null,
    ): string {
        if (strlen($binarySha256Bytes) !== 32) {
            throw new InvalidArgumentException('binarySha256Bytes must be 32 bytes.');
        }
        $flags = chr($landlockActive ? 1 : 0) . chr($seccompActive ? 1 : 0) . chr($ramOnly ? 1 : 0);
        $payload = self::NODE_ATTEST_DOMAIN
            . self::encodeLenPrefixed(self::realmDomainTag('node_attest', $networkRealm))
            . self::encodeLenPrefixed($nonceBytes)
            . self::encodeLenPrefixed($releaseVersion)
            . $binarySha256Bytes
            . $flags;

        if ($tee !== null) {
            $kindByte = self::teeKindByte($tee['kind'] ?? null);
            $measurement = $tee['measurement_hex'] ?? null;
            $quoteB64 = $tee['quote_b64'] ?? null;
            $reportData = $tee['report_data_hex'] ?? null;
            if (!is_string($measurement) || !is_string($quoteB64) || !is_string($reportData)) {
                throw new InvalidArgumentException('TEE fields measurement_hex, quote_b64, and report_data_hex must be strings.');
            }
            $payload .= "\x01"
                . chr($kindByte)
                . self::encodeLenPrefixed($measurement)
                . self::encodeLenPrefixed($quoteB64)
                . self::encodeLenPrefixed($reportData);
        } else {
            $payload .= "\x00";
        }

        return self::hash($payload);
    }

    /**
     * Matches Rust crates/p2p-discovery/src/integrity.rs::expected_tee_report_data.
     */
    public static function expectedTeeReportData(
        string $edPkBytes,
        string $mlPkBytes,
        string $binarySha256Bytes,
    ): string {
        return self::hash(self::TEE_BIND_DOMAIN . $edPkBytes . $mlPkBytes . $binarySha256Bytes);
    }
}
