<?php

declare(strict_types=1);

namespace Kawauso\Sdk;

use RuntimeException;

final class DeepPoolAcknowledgmentRequiredException extends RuntimeException
{
    /** @var array<string, mixed> */
    public readonly array $disclosure;
    public readonly string $requestId;

    /**
     * @param array<string, mixed> $disclosure
     */
    public function __construct(array $disclosure, string $requestId = '')
    {
        $summary = trim((string) ($disclosure['summary'] ?? $disclosure['settlement_window'] ?? ''));
        if ($summary === '') {
            $summary = 'Deep Pool settlement window acknowledgment is required.';
        }
        parent::__construct(
            "Deep Pool settlement acknowledgment required (set acknowledgeDeepPool=true to proceed): {$summary}",
        );
        $this->disclosure = $disclosure;
        $this->requestId = $requestId;
    }
}
