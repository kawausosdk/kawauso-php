<?php

declare(strict_types=1);

namespace Kawauso\Sdk;

use InvalidArgumentException;

/**
 * Universal checkout page visual theme helper for `/pay#<b64u>` fragments.
 */
final class CheckoutTheme
{
    public const BG_MODES = ['scenic', 'solid', 'custom'];

    public function __construct(
        public readonly ?string $title = null,
        public readonly ?string $brand = null,
        public readonly ?string $accent = null,
        public readonly ?string $bgMode = null,
        public readonly ?string $bgColor = null,
        public readonly ?string $bgUrl = null,
        public readonly ?string $borderColor = null,
        public readonly ?string $avatarUrl = null,
        public readonly ?string $successTitle = null,
        public readonly ?string $successSubtitle = null,
    ) {}

    /**
     * Convert a CheckoutTheme instance or associative array into `/pay#<b64u>` fragment keys.
     *
     * @param self|array<string, mixed> $theme
     * @return array<string, string>
     */
    public static function toFragmentFields(self|array $theme): array
    {
        $raw = $theme instanceof self
            ? [
                'title' => $theme->title,
                'brand' => $theme->brand,
                'accent' => $theme->accent,
                'bgMode' => $theme->bgMode,
                'bgColor' => $theme->bgColor,
                'bgUrl' => $theme->bgUrl,
                'borderColor' => $theme->borderColor,
                'avatarUrl' => $theme->avatarUrl,
                'successTitle' => $theme->successTitle,
                'successSubtitle' => $theme->successSubtitle,
            ]
            : $theme;

        $read = static function (array $keys) use ($raw): ?string {
            foreach ($keys as $key) {
                if (isset($raw[$key]) && is_string($raw[$key])) {
                    $trimmed = trim($raw[$key]);
                    if ($trimmed !== '') {
                        return $trimmed;
                    }
                }
            }
            return null;
        };

        $map = [
            't' => ['title'],
            'bn' => ['brand'],
            'ac' => ['accent'],
            'bgColor' => ['bgColor', 'bg_color'],
            'bg' => ['bgUrl', 'bg_url'],
            'borderColor' => ['borderColor', 'border_color'],
            'av' => ['avatarUrl', 'avatar_url'],
            'okTitle' => ['successTitle', 'success_title'],
            'okSub' => ['successSubtitle', 'success_subtitle'],
        ];

        $out = [];
        foreach ($map as $fragKey => $srcKeys) {
            $val = $read($srcKeys);
            if ($val !== null) {
                $out[$fragKey] = $val;
            }
        }

        $bgMode = $read(['bgMode', 'bg_mode']);
        if ($bgMode !== null) {
            if (!in_array($bgMode, self::BG_MODES, true)) {
                throw new InvalidArgumentException(
                    "Unsupported theme bgMode: {$bgMode} (expected scenic, solid, or custom).",
                );
            }
            $out['bgMode'] = $bgMode;
        }

        return $out;
    }
}
