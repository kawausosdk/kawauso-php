<?php

declare(strict_types=1);

namespace Kawauso\Sdk;

use InvalidArgumentException;
use RuntimeException;

final class KawausoClient
{
    public const DEFAULT_API_URL = 'https://api.kawauso.cash';
    public const DEFAULT_POW_BITS = 16;
    public const DEFAULT_ATTESTATION_CACHE_TTL_SECS = 1800;
    public const DEFAULT_WAIT_POLL_INTERVAL_MS = 3000;
    public const DEFAULT_WAIT_TIMEOUT_MS = 1_800_000;
    public const DEFAULT_CHECKOUT_EXPIRES_IN_SECS = 1800;

    private const CHECKOUT_RECEIVE_COINS = [
        'XMR' => true,
        'ZEC' => true,
        'USDC' => true,
    ];

    private const TERMINAL_SWAP_STATUSES = [
        'completed',
        'failed',
        'expired',
        'refunded',
        'pool_rejected',
    ];

    private const USD_STABLECOINS = [
        'USDC' => true,
        'USDT' => true,
        'DAI' => true,
        'PYUSD' => true,
        'USDE' => true,
    ];

    private const DEFAULT_COIN_CHAINS = [
        'BTC' => 'bitcoin',
        'XMR' => 'monero',
        'ZEC' => 'zcash',
        'ETH' => 'ethereum',
        'SOL' => 'solana',
        'USDC' => 'ethereum',
        'USDT' => 'ethereum',
        'LTC' => 'litecoin',
        'BCH' => 'bitcoincash',
        'DOGE' => 'dogecoin',
        'BNB' => 'bsc',
        'POL' => 'polygon',
        'MATIC' => 'polygon',
        'AVAX' => 'avalanche',
        'TRX' => 'tron',
        'ARB' => 'arbitrum',
        'OP' => 'optimism',
    ];

    private string $baseUrl;
    private ?string $sessionToken;
    private ?string $torSocks5Proxy;
    private int $timeoutSecs;
    private bool $autoVerify;
    /** @var list<string>|null */
    private ?array $approvedBinaryHashes;
    private bool $allowUnpinnedBinaryHash;
    private string $expectedRealm;
    private bool $requireTee;
    /** @var list<string>|null */
    private ?array $approvedTeeMeasurements;
    private bool $requireNoStoreCacheControl;
    private bool $allowUnverifiedCrypto;
    private mixed $ed25519Verifier;
    private mixed $mldsa65Verifier;
    private mixed $teeSignatureVerifier;
    private int $attestationCacheTtlSecs;
    /** @var array<string, mixed>|null */
    private ?array $verifiedVerdict = null;
    private float $verifiedExpiresAt = 0.0;
    /** @var array<string, string> */
    private array $defaultPayoutAddresses;

    /**
     * @param list<string>|null $approvedBinaryHashes
     * @param list<string>|null $approvedTeeMeasurements
     * @param (callable(string, string, string): bool)|null $ed25519Verifier
     * @param (callable(string, string, string): bool)|null $mldsa65Verifier
     * @param (callable(string, string, string, string): bool)|null $teeSignatureVerifier
     * @param array<string, string>|null $defaultPayoutAddresses
     */
    public function __construct(
        string $baseUrl,
        ?string $sessionToken = null,
        ?string $torSocks5Proxy = null,
        int $timeoutSecs = 30,
        ?bool $autoVerify = null,
        ?array $approvedBinaryHashes = null,
        bool $requireTee = false,
        ?array $approvedTeeMeasurements = null,
        bool $requireNoStoreCacheControl = true,
        bool $allowUnpinnedBinaryHash = false,
        string $expectedRealm = Integrity::DEFAULT_NETWORK_REALM,
        bool $allowUnverifiedCrypto = false,
        bool $requireAttestation = false,
        ?callable $ed25519Verifier = null,
        ?callable $mldsa65Verifier = null,
        ?callable $teeSignatureVerifier = null,
        int $attestationCacheTtlSecs = self::DEFAULT_ATTESTATION_CACHE_TTL_SECS,
        ?array $defaultPayoutAddresses = null,
    ) {
        $this->baseUrl = Integrity::validateBaseUrl($baseUrl, true);
        $this->sessionToken = $sessionToken;
        $this->torSocks5Proxy = ($torSocks5Proxy !== null && trim($torSocks5Proxy) !== '')
            ? Integrity::validateTorSocks5Proxy($torSocks5Proxy)
            : null;
        $this->timeoutSecs = $timeoutSecs;
        $this->approvedBinaryHashes = $approvedBinaryHashes;
        $this->allowUnpinnedBinaryHash = $allowUnpinnedBinaryHash;
        $this->expectedRealm = trim($expectedRealm) !== '' ? trim($expectedRealm) : Integrity::DEFAULT_NETWORK_REALM;
        $this->requireTee = $requireTee;
        $this->approvedTeeMeasurements = $approvedTeeMeasurements;
        $this->requireNoStoreCacheControl = $requireNoStoreCacheControl;
        $this->allowUnverifiedCrypto = $allowUnverifiedCrypto;
        $this->ed25519Verifier = $ed25519Verifier;
        $this->mldsa65Verifier = $mldsa65Verifier;
        $this->teeSignatureVerifier = $teeSignatureVerifier;
        $this->attestationCacheTtlSecs = $attestationCacheTtlSecs > 0
            ? $attestationCacheTtlSecs
            : self::DEFAULT_ATTESTATION_CACHE_TTL_SECS;

        $hasPinned = ($approvedBinaryHashes !== null && $approvedBinaryHashes !== [])
            || ($approvedTeeMeasurements !== null && $approvedTeeMeasurements !== []);
        if ($requireAttestation) {
            $this->autoVerify = true;
        } elseif ($autoVerify !== null) {
            $this->autoVerify = $autoVerify;
        } else {
            $this->autoVerify = $hasPinned || $requireTee;
        }
        $this->defaultPayoutAddresses = self::normalizePayoutAddresses($defaultPayoutAddresses);
    }

    /**
     * Zero-config constructor reading standard KAWAUSO_* / TOR_SOCKS5_PROXY environment variables:
     * - KAWAUSO_API_URL (default https://api.kawauso.cash, validated fail-closed)
     * - TOR_SOCKS5_PROXY (fallback KAWAUSO_TOR_PROXY, validated socks5h://)
     * - KAWAUSO_APPROVED_BINARY_HASHES (comma-separated 64-char SHA-256 hex hashes; enables autoVerify)
     * - KAWAUSO_PAYOUT_XMR, KAWAUSO_PAYOUT_ZEC, KAWAUSO_PAYOUT_USDC (optional default destinations)
     *
     * @param array<string, string>|null $env Optional explicit env map for testing.
     * @param array<string, mixed> $overrides Optional constructor overrides.
     */
    public static function fromEnv(?array $env = null, array $overrides = []): self
    {
        $getEnv = static function (string $key) use ($env): ?string {
            if ($env !== null) {
                $val = $env[$key] ?? null;
                return is_string($val) ? trim($val) : null;
            }
            $val = getenv($key);
            if (is_string($val)) {
                return trim($val);
            }
            if (isset($_ENV[$key]) && is_string($_ENV[$key])) {
                return trim($_ENV[$key]);
            }
            return null;
        };

        $envUrl = $getEnv('KAWAUSO_API_URL');
        $baseUrl = isset($overrides['baseUrl']) && is_string($overrides['baseUrl']) && trim($overrides['baseUrl']) !== ''
            ? $overrides['baseUrl']
            : (($envUrl !== null && $envUrl !== '') ? $envUrl : self::DEFAULT_API_URL);

        $envProxy = $getEnv('TOR_SOCKS5_PROXY');
        if ($envProxy === null || $envProxy === '') {
            $envProxy = $getEnv('KAWAUSO_TOR_PROXY');
        }
        $torProxy = array_key_exists('torSocks5Proxy', $overrides)
            ? (is_string($overrides['torSocks5Proxy']) ? $overrides['torSocks5Proxy'] : null)
            : (($envProxy !== null && $envProxy !== '') ? $envProxy : null);

        $approvedHashes = array_key_exists('approvedBinaryHashes', $overrides)
            ? (is_array($overrides['approvedBinaryHashes']) ? $overrides['approvedBinaryHashes'] : null)
            : self::parseApprovedBinaryHashesEnv($getEnv('KAWAUSO_APPROVED_BINARY_HASHES'));

        $payouts = [];
        foreach (['XMR' => 'KAWAUSO_PAYOUT_XMR', 'ZEC' => 'KAWAUSO_PAYOUT_ZEC', 'USDC' => 'KAWAUSO_PAYOUT_USDC'] as $coin => $envKey) {
            $addr = $getEnv($envKey);
            if ($addr !== null && $addr !== '') {
                $payouts[$coin] = $addr;
            }
        }
        if (isset($overrides['defaultPayoutAddresses']) && is_array($overrides['defaultPayoutAddresses'])) {
            $payouts = array_merge($payouts, self::normalizePayoutAddresses($overrides['defaultPayoutAddresses']));
        }

        return new self(
            baseUrl: $baseUrl,
            sessionToken: isset($overrides['sessionToken']) && is_string($overrides['sessionToken']) ? $overrides['sessionToken'] : null,
            torSocks5Proxy: $torProxy,
            timeoutSecs: isset($overrides['timeoutSecs']) && is_int($overrides['timeoutSecs']) ? $overrides['timeoutSecs'] : 30,
            autoVerify: isset($overrides['autoVerify']) && is_bool($overrides['autoVerify']) ? $overrides['autoVerify'] : null,
            approvedBinaryHashes: $approvedHashes,
            requireTee: isset($overrides['requireTee']) && is_bool($overrides['requireTee']) ? $overrides['requireTee'] : false,
            approvedTeeMeasurements: isset($overrides['approvedTeeMeasurements']) && is_array($overrides['approvedTeeMeasurements']) ? $overrides['approvedTeeMeasurements'] : null,
            requireNoStoreCacheControl: isset($overrides['requireNoStoreCacheControl']) && is_bool($overrides['requireNoStoreCacheControl']) ? $overrides['requireNoStoreCacheControl'] : true,
            allowUnpinnedBinaryHash: isset($overrides['allowUnpinnedBinaryHash']) && is_bool($overrides['allowUnpinnedBinaryHash']) ? $overrides['allowUnpinnedBinaryHash'] : false,
            expectedRealm: isset($overrides['expectedRealm']) && is_string($overrides['expectedRealm']) ? $overrides['expectedRealm'] : Integrity::DEFAULT_NETWORK_REALM,
            allowUnverifiedCrypto: isset($overrides['allowUnverifiedCrypto']) && is_bool($overrides['allowUnverifiedCrypto']) ? $overrides['allowUnverifiedCrypto'] : false,
            requireAttestation: isset($overrides['requireAttestation']) && is_bool($overrides['requireAttestation']) ? $overrides['requireAttestation'] : false,
            ed25519Verifier: is_callable($overrides['ed25519Verifier'] ?? null) ? $overrides['ed25519Verifier'] : null,
            mldsa65Verifier: is_callable($overrides['mldsa65Verifier'] ?? null) ? $overrides['mldsa65Verifier'] : null,
            teeSignatureVerifier: is_callable($overrides['teeSignatureVerifier'] ?? null) ? $overrides['teeSignatureVerifier'] : null,
            attestationCacheTtlSecs: isset($overrides['attestationCacheTtlSecs']) && is_int($overrides['attestationCacheTtlSecs']) ? $overrides['attestationCacheTtlSecs'] : self::DEFAULT_ATTESTATION_CACHE_TTL_SECS,
            defaultPayoutAddresses: $payouts,
        );
    }

    public function getDefaultPayoutAddress(string $coin): ?string
    {
        [, $asset] = self::resolveCoinSpec($coin);
        return $this->defaultPayoutAddresses[$asset] ?? null;
    }

    /**
     * @return list<string>|null
     */
    private static function parseApprovedBinaryHashesEnv(?string $raw): ?array
    {
        if ($raw === null || trim($raw) === '') {
            return null;
        }
        $hashes = [];
        foreach (explode(',', $raw) as $part) {
            $trimmed = trim($part);
            if ($trimmed === '') {
                continue;
            }
            $lower = strtolower($trimmed);
            $clean = str_starts_with($lower, '0x') ? substr($lower, 2) : $lower;
            if (preg_match('/^[0-9a-f]{64}$/', $clean) !== 1) {
                throw new InvalidArgumentException(
                    "Invalid SHA-256 hash in KAWAUSO_APPROVED_BINARY_HASHES: expected 64 hex chars, got '{$trimmed}'.",
                );
            }
            $hashes[] = $clean;
        }
        if ($hashes === []) {
            throw new InvalidArgumentException(
                'KAWAUSO_APPROVED_BINARY_HASHES was set but contained no valid SHA-256 hashes.',
            );
        }
        return $hashes;
    }

    /**
     * @param array<string, mixed>|null $raw
     * @return array<string, string>
     */
    private static function normalizePayoutAddresses(?array $raw): array
    {
        $out = [];
        if ($raw === null) {
            return $out;
        }
        foreach ($raw as $key => $val) {
            if (!is_string($key) || !is_string($val)) {
                continue;
            }
            $coin = strtoupper(trim($key));
            $addr = trim($val);
            if ($coin !== '' && $addr !== '') {
                $out[$coin] = $addr;
            }
        }
        return $out;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function getNodeVerdict(): ?array
    {
        if ($this->verifiedVerdict === null || microtime(true) >= $this->verifiedExpiresAt) {
            return null;
        }
        return $this->verifiedVerdict;
    }

    /**
     * Lazily verify GET /v1/node/attestation and cache the result for attestationCacheTtlSecs.
     *
     * @return array<string, mixed>|null
     */
    public function ensureNodeVerified(): ?array
    {
        if (!$this->autoVerify) {
            return null;
        }
        if ($this->verifiedVerdict !== null && microtime(true) < $this->verifiedExpiresAt) {
            return $this->verifiedVerdict;
        }

        $options = [
            'allowUnpinnedBinaryHash' => $this->allowUnpinnedBinaryHash,
            'expectedRealm' => $this->expectedRealm,
            'requireTee' => $this->requireTee,
            'requireNoStoreCacheControl' => $this->requireNoStoreCacheControl,
            'torSocks5Proxy' => $this->torSocks5Proxy,
            'allowUnverifiedCrypto' => $this->allowUnverifiedCrypto,
            'timeoutSecs' => min($this->timeoutSecs, 8),
        ];
        if ($this->approvedTeeMeasurements !== null) {
            $options['approvedTeeMeasurements'] = $this->approvedTeeMeasurements;
        }
        if (is_callable($this->ed25519Verifier)) {
            $options['ed25519Verifier'] = $this->ed25519Verifier;
        }
        if (is_callable($this->mldsa65Verifier)) {
            $options['mldsa65Verifier'] = $this->mldsa65Verifier;
        }
        if (is_callable($this->teeSignatureVerifier)) {
            $options['teeSignatureVerifier'] = $this->teeSignatureVerifier;
        }

        $verdict = Integrity::verifyNodeBeforeUse(
            $this->baseUrl,
            $this->approvedBinaryHashes ?? [],
            $options,
        );
        if (($verdict['ok'] ?? false) !== true) {
            $reasons = is_array($verdict['reasons'] ?? null)
                ? implode('; ', array_map('strval', $verdict['reasons']))
                : 'unknown attestation failure';
            throw new RuntimeException("Node attestation failed for {$this->baseUrl}: {$reasons}");
        }

        $this->verifiedVerdict = $verdict;
        $this->verifiedExpiresAt = microtime(true) + (float) $this->attestationCacheTtlSecs;
        return $verdict;
    }

    public function getSessionToken(): ?string
    {
        return $this->sessionToken;
    }

    public function setSessionToken(?string $token): void
    {
        $this->sessionToken = $token;
    }

    /**
     * Parse X-Kawauso-Pow-Bits header clamped to 1..=24 (defaults to 16).
     */
    public static function parsePowBitsHeader(?string $raw, int $defaultBits = self::DEFAULT_POW_BITS): int
    {
        if ($raw === null) {
            return $defaultBits;
        }
        $trimmed = trim($raw);
        if ($trimmed === '' || !ctype_digit($trimmed)) {
            return $defaultBits;
        }
        $parsed = (int) $trimmed;
        return min(24, max(1, $parsed));
    }

    /**
     * Solve an X-Kawauso-Pow-Challenge with difficultyBits leading zero bits in SHA-256.
     */
    public static function solvePowHeader(string $challenge, int $difficultyBits = self::DEFAULT_POW_BITS): string
    {
        $fullBytes = intdiv($difficultyBits, 8);
        $remBits = $difficultyBits % 8;
        $remMask = $remBits > 0 ? ((0xFF << (8 - $remBits)) & 0xFF) : 0;

        for ($nonce = 0; $nonce < 5_000_000; $nonce++) {
            $candidate = $challenge . ':' . $nonce;
            $digest = hash('sha256', $candidate, true);
            $ok = true;
            for ($i = 0; $i < $fullBytes; $i++) {
                if (ord($digest[$i]) !== 0) {
                    $ok = false;
                    break;
                }
            }
            if ($ok && ($remBits === 0 || (ord($digest[$fullBytes]) & $remMask) === 0)) {
                return $candidate;
            }
        }

        throw new RuntimeException('PoW budget exhausted.');
    }

    /**
     * POST /v1/auth/challenge
     *
     * @return array<string, mixed>
     */
    public function requestAuthChallenge(string $ed25519Pubkey, string $mlDsaPubkey): array
    {
        return $this->request('POST', '/v1/auth/challenge', [
            'ed25519_pubkey' => $ed25519Pubkey,
            'ml_dsa_pubkey' => $mlDsaPubkey,
        ]);
    }

    /**
     * POST /v1/auth/verify and store the returned ephemeral session_token.
     *
     * @param array{
     *   nonce: string,
     *   ed25519_pubkey: string,
     *   ml_dsa_pubkey: string,
     *   ed25519_sig: string,
     *   ml_dsa_sig: string
     * } $payload
     * @return array<string, mixed>
     */
    public function verifyAuth(array $payload): array
    {
        $res = $this->request('POST', '/v1/auth/verify', $payload);
        if (isset($res['session_token']) && is_string($res['session_token']) && $res['session_token'] !== '') {
            $this->sessionToken = $res['session_token'];
        }
        return $res;
    }

    /**
     * Execute POST /v1/auth/challenge -> $signFn($nonce, $domain) -> POST /v1/auth/verify.
     *
     * @param callable(string, string): array{ed25519_sig: string, ml_dsa_sig: string} $signFn
     * @return array<string, mixed>
     */
    public function authenticate(string $ed25519Pubkey, string $mlDsaPubkey, callable $signFn): array
    {
        $chal = $this->requestAuthChallenge($ed25519Pubkey, $mlDsaPubkey);
        $sigs = $signFn((string) $chal['nonce'], (string) $chal['challenge_domain']);
        return $this->verifyAuth([
            'nonce' => (string) $chal['nonce'],
            'ed25519_pubkey' => $ed25519Pubkey,
            'ml_dsa_pubkey' => $mlDsaPubkey,
            'ed25519_sig' => (string) $sigs['ed25519_sig'],
            'ml_dsa_sig' => (string) $sigs['ml_dsa_sig'],
        ]);
    }

    /**
     * POST /v1/quotes
     *
     * @param array<string, mixed> $req
     * @return array<string, mixed>
     */
    public function getQuotes(array $req): array
    {
        return $this->request('POST', '/v1/quotes', $req);
    }

    /**
     * POST /v1/swap/build
     *
     * @param array<string, mixed> $req
     * @return array<string, mixed>
     */
    public function buildSwap(array $req): array
    {
        return $this->request('POST', '/v1/swap/build', $req);
    }

    /**
     * One-call helper: auto-verifies node, quotes best route, checks fee caps, and builds swap.
     *
     * @param array{
     *   payCoin?: string,
     *   pay_coin?: string,
     *   receiveCoin?: string,
     *   receive_coin?: string,
     *   amountIn?: float|int|string,
     *   amount_in?: float|int|string,
     *   amountUsd?: float|int|string,
     *   amount_usd?: float|int|string,
     *   toAddress?: string,
     *   to_address?: string,
     *   mode?: string,
     *   payChain?: string,
     *   receiveChain?: string,
     *   refundAddress?: string,
     *   stealthMetaAddress?: string,
     *   slippageBps?: int,
     *   privacyPool?: string,
     *   maxFeeBps?: int,
     *   allowCustodialExchanges?: bool,
     *   allow_custodial_exchanges?: bool,
     *   acknowledgeDeepPool?: bool,
     *   acknowledge_deep_pool?: bool
     * } $params
     * @return array{
     *   swapId: string,
     *   depositAddress: string,
     *   payCoin: string,
     *   expectedAmountIn: string,
     *   minAmountOut: string,
     *   expiresAtUnix: int,
     *   raw: array{quote: array<string, mixed>, swap: array<string, mixed>}
     * }
     */
    public function createPayment(array $params): array
    {
        $payCoin = (string) ($params['payCoin'] ?? $params['pay_coin'] ?? '');
        $receiveCoin = (string) ($params['receiveCoin'] ?? $params['receive_coin'] ?? '');
        $amountInRaw = $params['amountIn'] ?? $params['amount_in'] ?? null;
        $amountUsdRaw = $params['amountUsd'] ?? $params['amount_usd'] ?? null;
        $toAddress = trim((string) ($params['toAddress'] ?? $params['to_address'] ?? ''));
        $mode = trim((string) ($params['mode'] ?? 'stream'));
        if ($mode === '') {
            $mode = 'stream';
        }
        if ($mode !== 'stream' && $mode !== 'deep_pool') {
            throw new InvalidArgumentException("Unsupported mode: {$mode}");
        }
        $maxFeeBps = (int) ($params['maxFeeBps'] ?? $params['max_fee_bps'] ?? 500);
        if ($maxFeeBps < 0) {
            throw new InvalidArgumentException('maxFeeBps must be non-negative.');
        }
        $allowCustodialExchanges = (bool) ($params['allowCustodialExchanges'] ?? $params['allow_custodial_exchanges'] ?? false);
        $acknowledgeDeepPool = (bool) ($params['acknowledgeDeepPool'] ?? $params['acknowledge_deep_pool'] ?? false);

        [$srcChain, $srcAsset] = self::resolveCoinSpec(
            $payCoin,
            isset($params['payChain']) ? (string) $params['payChain'] : null,
        );
        [$dstChain, $dstAsset] = self::resolveCoinSpec(
            $receiveCoin,
            isset($params['receiveChain']) ? (string) $params['receiveChain'] : null,
        );
        if ($toAddress === '') {
            $toAddress = $this->defaultPayoutAddresses[$dstAsset] ?? '';
        }
        if ($toAddress === '') {
            throw new InvalidArgumentException('toAddress must not be empty.');
        }
        $amountIn = self::resolvePaymentAmountIn($amountInRaw, $amountUsdRaw, $srcAsset);

        $quoteReq = [
            'source_chain' => $srcChain,
            'source_asset' => $srcAsset,
            'destination_chain' => $dstChain,
            'destination_asset' => $dstAsset,
            'amount_in' => $amountIn,
            'settlement_rail' => self::inferSettlementRail($dstAsset),
            'mode' => $mode,
        ];
        if (isset($params['slippageBps'])) {
            $quoteReq['slippage_bps'] = (int) $params['slippageBps'];
        }
        if (isset($params['privacyPool'])) {
            $quoteReq['privacy_pool'] = (string) $params['privacyPool'];
        }
        if ($allowCustodialExchanges) {
            $quoteReq['allow_custodial_exchanges'] = true;
        }

        $quote = $this->getQuotes($quoteReq);
        $disclosure = $quote['deep_pool_disclosure'] ?? null;
        if (
            $mode === 'deep_pool'
            && !$acknowledgeDeepPool
            && is_array($disclosure)
            && (($disclosure['requires_acknowledgment'] ?? true) !== false)
        ) {
            throw new DeepPoolAcknowledgmentRequiredException(
                $disclosure,
                (string) ($quote['request_id'] ?? ''),
            );
        }
        $best = is_array($quote['best'] ?? null)
            ? $quote['best']
            : (is_array($quote['candidates'][0] ?? null) ? $quote['candidates'][0] : null);
        if ($best === null) {
            throw new RuntimeException('No eligible swap routes returned.');
        }

        $totalFee = (int) ($best['affiliate_fee_bps'] ?? 0) + (int) ($best['pool_protocol_fee_bps'] ?? 0);
        if ($totalFee > $maxFeeBps) {
            throw new RuntimeException("Quote total fee ({$totalFee} bps) exceeds maxFeeBps ({$maxFeeBps}).");
        }
        $minOut = (string) ($best['min_amount_out'] ?? '');
        if (!is_numeric($minOut) || (float) $minOut <= 0.0) {
            throw new RuntimeException('Quote min_amount_out must be positive.');
        }

        $buildReq = [
            'request_id' => (string) $quote['request_id'],
            'route_id' => (string) $best['route_id'],
            'destination_address' => $toAddress,
            'mode' => $mode,
        ];
        if (isset($params['refundAddress'])) {
            $buildReq['refund_address'] = (string) $params['refundAddress'];
        }
        if (isset($params['stealthMetaAddress'])) {
            $buildReq['stealth_meta_address'] = (string) $params['stealthMetaAddress'];
        }
        if (isset($params['privacyPool'])) {
            $buildReq['privacy_pool'] = (string) $params['privacyPool'];
        }
        if ($acknowledgeDeepPool) {
            $buildReq['acknowledge_deep_pool'] = true;
        }

        $swap = $this->buildSwap($buildReq);

        return [
            'swapId' => (string) $swap['swap_id'],
            'depositAddress' => (string) $swap['deposit_address'],
            'payCoin' => $srcAsset,
            'expectedAmountIn' => (string) $swap['expected_amount_in'],
            'minAmountOut' => (string) $swap['min_amount_out'],
            'expiresAtUnix' => (int) $swap['expires_at_unix'],
            'raw' => [
                'quote' => $quote,
                'swap' => $swap,
            ],
        ];
    }

    /**
     * @return array{0: string, 1: string}
     */
    private static function resolveCoinSpec(string $coin, ?string $chainOverride = null): array
    {
        $raw = trim($coin);
        if ($raw === '') {
            throw new InvalidArgumentException('Coin ticker must not be empty.');
        }
        $override = $chainOverride !== null ? strtolower(trim($chainOverride)) : '';
        $colonPos = strpos($raw, ':');
        if ($colonPos !== false) {
            $parsedChain = strtolower(trim(substr($raw, 0, $colonPos)));
            $asset = strtoupper(trim(substr($raw, $colonPos + 1)));
            if ($parsedChain === '' || $asset === '') {
                throw new InvalidArgumentException("Invalid coin specifier: {$coin}");
            }
            return [$override !== '' ? $override : $parsedChain, $asset];
        }
        $asset = strtoupper($raw);
        $chain = $override !== '' ? $override : (self::DEFAULT_COIN_CHAINS[$asset] ?? strtolower($asset));
        return [$chain, $asset];
    }

    private static function inferSettlementRail(string $receiveAsset): string
    {
        return match (strtoupper(trim($receiveAsset))) {
            'XMR' => 'native_xmr',
            'USDC' => 'private_usdc',
            default => 'universal_private',
        };
    }

    private static function formatPositiveAmount(mixed $amount, string $fieldName = 'amountIn'): string
    {
        if (is_bool($amount) || $amount === null) {
            throw new InvalidArgumentException("{$fieldName} must be a positive finite number.");
        }
        if (is_string($amount)) {
            $trimmed = trim($amount);
            if ($trimmed === '' || !is_numeric($trimmed)) {
                throw new InvalidArgumentException("{$fieldName} must be a positive finite number.");
            }
            $num = (float) $trimmed;
            if (!is_finite($num) || $num <= 0.0) {
                throw new InvalidArgumentException("{$fieldName} must be a positive finite number.");
            }
            if (preg_match('/^\d+(\.\d+)?$/', $trimmed) === 1) {
                return $trimmed;
            }
            return rtrim(rtrim(sprintf('%.8F', $num), '0'), '.');
        }
        if (!is_int($amount) && !is_float($amount)) {
            throw new InvalidArgumentException("{$fieldName} must be a positive finite number.");
        }
        $num = (float) $amount;
        if (!is_finite($num) || $num <= 0.0) {
            throw new InvalidArgumentException("{$fieldName} must be a positive finite number.");
        }
        $str = (string) $amount;
        if (!str_contains(strtolower($str), 'e')) {
            return $str;
        }
        return rtrim(rtrim(sprintf('%.8F', $num), '0'), '.');
    }

    private static function resolvePaymentAmountIn(mixed $amountIn, mixed $amountUsd, string $srcAsset): string
    {
        $hasIn = $amountIn !== null;
        $hasUsd = $amountUsd !== null;
        if ($hasIn && $hasUsd) {
            throw new InvalidArgumentException('Provide either amountIn or deprecated amountUsd, not both.');
        }
        if ($hasIn) {
            return self::formatPositiveAmount($amountIn, 'amountIn');
        }
        if ($hasUsd) {
            $upper = strtoupper(trim($srcAsset));
            if (!isset(self::USD_STABLECOINS[$upper])) {
                throw new InvalidArgumentException(
                    "amountUsd is only allowed for USD stablecoins (USDC, USDT, DAI, PYUSD, USDE); pass amountIn in source-asset units for {$upper}.",
                );
            }
            return self::formatPositiveAmount($amountUsd, 'amountUsd');
        }
        throw new InvalidArgumentException('amountIn must be provided in source-asset units.');
    }

    /**
     * GET /v1/status/{id}
     *
     * @return array<string, mixed>
     */
    public function getStatus(string $txOrRequestId): array
    {
        return $this->request('GET', '/v1/status/' . rawurlencode($txOrRequestId));
    }

    /**
     * POST /v1/sidecar/relay
     *
     * @param array<string, mixed> $req
     * @return array<string, mixed>
     */
    public function relaySidecarWebhook(array $req): array
    {
        return $this->request('POST', '/v1/sidecar/relay', $req);
    }

    /**
     * Generate a blind `/pay#<b64u>` checkout URL in one call.
     * Auto-maps receiveCoin (XMR, ZEC, USDC) to (settlement_rail, asset) and expires_at_unix = now + expiresInSecs.
     *
     * @param array{
     *   baseUrl?: string,
     *   destination: string,
     *   amount: float|int|string,
     *   receiveCoin: string,
     *   mode?: string,
     *   expiresInSecs?: int,
     *   encryptedOrderRef?: string,
     *   merchantPubkeyHybrid?: string,
     *   merchantSigHybrid?: string,
     *   nowUnix?: int,
     *   theme?: CheckoutTheme|array<string, mixed>
     * } $params
     * @return array{url: string, fragment: array<string, mixed>}
     */
    public static function createCheckoutLink(array $params): array
    {
        $destination = trim((string) ($params['destination'] ?? ''));
        if ($destination === '') {
            throw new InvalidArgumentException('destination must not be empty.');
        }
        $asset = strtoupper(trim((string) ($params['receiveCoin'] ?? $params['receive_coin'] ?? '')));
        if (!isset(self::CHECKOUT_RECEIVE_COINS[$asset])) {
            throw new InvalidArgumentException("Unsupported checkout receiveCoin: {$asset} (expected XMR, ZEC, or USDC).");
        }
        $amount = self::formatPositiveAmount($params['amount'] ?? null, 'amount');
        $mode = trim((string) ($params['mode'] ?? 'stream'));
        if ($mode === '') {
            $mode = 'stream';
        }
        if ($mode !== 'stream' && $mode !== 'deep_pool') {
            throw new InvalidArgumentException("Unsupported mode: {$mode}");
        }
        $expiresInSecs = (int) ($params['expiresInSecs'] ?? $params['expires_in_secs'] ?? self::DEFAULT_CHECKOUT_EXPIRES_IN_SECS);
        if ($expiresInSecs <= 0) {
            throw new InvalidArgumentException('expiresInSecs must be a positive integer.');
        }
        $nowUnix = isset($params['nowUnix']) && is_int($params['nowUnix']) ? $params['nowUnix'] : time();

        $fragment = [
            'destination' => $destination,
            'amount' => $amount,
            'settlement_rail' => self::inferSettlementRail($asset),
            'asset' => $asset,
            'encrypted_order_ref' => (string) ($params['encryptedOrderRef'] ?? $params['encrypted_order_ref'] ?? ''),
            'merchant_pubkey_hybrid' => (string) ($params['merchantPubkeyHybrid'] ?? $params['merchant_pubkey_hybrid'] ?? ''),
            'merchant_sig_hybrid' => (string) ($params['merchantSigHybrid'] ?? $params['merchant_sig_hybrid'] ?? ''),
            'mode' => $mode,
            'expires_at_unix' => $nowUnix + $expiresInSecs,
        ];
        if (isset($params['theme'])) {
            $themeInput = $params['theme'];
            if (!$themeInput instanceof CheckoutTheme && !is_array($themeInput)) {
                throw new InvalidArgumentException('theme must be a CheckoutTheme instance or associative array.');
            }
            $fragment = array_merge($fragment, CheckoutTheme::toFragmentFields($themeInput));
        }
        $encodedJson = json_encode($fragment, JSON_THROW_ON_ERROR);
        $b64u = rtrim(strtr(base64_encode($encodedJson), '+/', '-_'), '=');

        $rawBase = trim((string) ($params['baseUrl'] ?? $params['base_url'] ?? ''));
        $prefix = $rawBase !== ''
            ? Integrity::validateBaseUrl($rawBase, true) . '/pay'
            : '/pay';

        return [
            'url' => $prefix . '#' . $b64u,
            'fragment' => $fragment,
        ];
    }

    /**
     * Decode a `/pay#<b64u>` URL or raw base64url fragment back into an associative array.
     *
     * @return array<string, mixed>
     */
    public static function decodeCheckoutFragment(string $urlOrHash): array
    {
        $hashPos = strrpos($urlOrHash, '#');
        $raw = trim($hashPos !== false ? substr($urlOrHash, $hashPos + 1) : $urlOrHash);
        if ($raw === '') {
            throw new InvalidArgumentException('Checkout fragment must not be empty.');
        }
        $padded = strtr($raw, '-_', '+/') . str_repeat('=', (4 - (strlen($raw) % 4)) % 4);
        $decodedBytes = base64_decode($padded, true);
        if ($decodedBytes === false) {
            throw new InvalidArgumentException('Invalid base64url checkout fragment.');
        }
        $parsed = json_decode($decodedBytes, true, 512, JSON_THROW_ON_ERROR);
        if (!is_array($parsed)) {
            throw new InvalidArgumentException('Checkout fragment payload must be a JSON object.');
        }
        return $parsed;
    }

    /**
     * Poll GET /v1/status/{id} until completed, failed, expired, refunded, or pool_rejected, invoking optional $onUpdate callback.
     *
     * @param (callable(array<string, mixed>): void)|null $onUpdate
     * @return array<string, mixed>
     */
    public function waitForPayment(
        string $txOrRequestId,
        int $pollIntervalMs = self::DEFAULT_WAIT_POLL_INTERVAL_MS,
        int $timeoutMs = self::DEFAULT_WAIT_TIMEOUT_MS,
        ?callable $onUpdate = null,
    ): array {
        $intervalSecs = ($pollIntervalMs > 0 ? $pollIntervalMs : self::DEFAULT_WAIT_POLL_INTERVAL_MS) / 1000.0;
        $timeoutSecs = ($timeoutMs > 0 ? $timeoutMs : self::DEFAULT_WAIT_TIMEOUT_MS) / 1000.0;
        $deadline = microtime(true) + $timeoutSecs;

        while (true) {
            $st = $this->getStatus($txOrRequestId);
            if ($onUpdate !== null) {
                $onUpdate($st);
            }
            if (in_array($st['status'] ?? '', self::TERMINAL_SWAP_STATUSES, true)) {
                return $st;
            }
            $remaining = $deadline - microtime(true);
            if ($remaining <= 0.0) {
                throw new RuntimeException("Timed out waiting for payment {$txOrRequestId}.");
            }
            $sleepUs = (int) round(min($intervalSecs, $remaining) * 1_000_000.0);
            if ($sleepUs > 0) {
                usleep($sleepUs);
            }
        }
    }

    /**
     * Poll GET /v1/status/{id} until completed, failed, expired, refunded, or pool_rejected.
     *
     * @return array<string, mixed>
     */
    public function pollUntilConfirmed(
        string $txOrRequestId,
        int $intervalSecs = 3,
        int $timeoutSecs = 300,
    ): array {
        $deadline = microtime(true) + $timeoutSecs;
        while (true) {
            $st = $this->getStatus($txOrRequestId);
            if (in_array($st['status'] ?? '', self::TERMINAL_SWAP_STATUSES, true)) {
                return $st;
            }
            if (microtime(true) >= $deadline) {
                throw new RuntimeException("Timed out polling {$txOrRequestId}.");
            }
            sleep(max(1, $intervalSecs));
        }
    }

    /**
     * @param array<string, mixed>|null $payload
     * @return array<string, mixed>
     */
    private function request(
        string $method,
        string $path,
        ?array $payload = null,
        ?string $powHeader = null,
        int $attempt = 0,
    ): array {
        if ($attempt === 0) {
            $this->ensureNodeVerified();
        }
        $url = $this->baseUrl . $path;
        $headers = ['Accept: application/json', 'Content-Type: application/json'];
        if ($this->sessionToken !== null && $this->sessionToken !== '') {
            $headers[] = 'Authorization: Bearer ' . $this->sessionToken;
        }
        if ($powHeader !== null && $powHeader !== '') {
            $headers[] = 'X-Kawauso-Pow: ' . $powHeader;
        }

        $responseHeaders = [];
        $rawBody = '';
        $overflowed = false;
        $ch = curl_init($url);
        if ($ch === false) {
            throw new RuntimeException('Failed to initialize cURL handle.');
        }

        $opts = [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_TIMEOUT => $this->timeoutSecs,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_HEADERFUNCTION => static function ($curl, string $line) use (&$responseHeaders): int {
                $parts = explode(':', $line, 2);
                if (count($parts) === 2) {
                    $responseHeaders[strtolower(trim($parts[0]))] = trim($parts[1]);
                }
                return strlen($line);
            },
        ];
        if ($payload !== null) {
            $encoded = json_encode($payload, JSON_THROW_ON_ERROR);
            $opts[CURLOPT_POSTFIELDS] = $encoded;
        }

        curl_setopt_array($ch, $opts);
        Integrity::applyCurlSecurityOptions(
            $ch,
            $this->torSocks5Proxy,
            $rawBody,
            $overflowed,
            Integrity::MAX_RESPONSE_BYTES,
        );
        $execOk = curl_exec($ch);
        $curlErr = curl_error($ch);
        $statusCode = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if ($overflowed) {
            throw new RuntimeException('Kawauso HTTP response exceeded 2 MiB maximum size.');
        }
        if ($execOk === false) {
            throw new RuntimeException('Kawauso HTTP request failed: ' . $curlErr);
        }

        if ($statusCode === 429 && $attempt < 2) {
            $challenge = $responseHeaders['x-kawauso-pow-challenge'] ?? null;
            if ($challenge !== null && $challenge !== '') {
                $bits = self::parsePowBitsHeader($responseHeaders['x-kawauso-pow-bits'] ?? null);
                $solved = self::solvePowHeader($challenge, $bits);
                return $this->request($method, $path, $payload, $solved, $attempt + 1);
            }
            $retryAfter = min(max((int) ($responseHeaders['retry-after'] ?? 1), 1), 10);
            sleep($retryAfter);
            return $this->request($method, $path, $payload, null, $attempt + 1);
        }

        if ($statusCode >= 300 && $statusCode < 400) {
            throw new RuntimeException("HTTP redirects are disabled (received HTTP {$statusCode}).");
        }
        if ($statusCode < 200 || $statusCode >= 300) {
            throw new RuntimeException("Kawauso API {$statusCode}: {$rawBody}");
        }

        if ($rawBody === '') {
            return [];
        }

        $decoded = json_decode((string) $rawBody, true, 512, JSON_THROW_ON_ERROR);
        return is_array($decoded) ? $decoded : [];
    }
}
