<?php

namespace App\Services;

use Attribute;
use InvalidArgumentException;

#[Attribute(Attribute::TARGET_METHOD | Attribute::TARGET_PARAMETER | Attribute::IS_REPEATABLE)]
final readonly class FieldAccess
{
    public const array MODES = ['R', 'W', 'X', 'RW', 'RX', 'WX', 'RWX'];

    public function __construct(public string $field, public string $mode)
    {
        if (! in_array($mode, self::MODES, true) || ! preg_match('/\A[a-zA-Z0-9_.-]+\z/', $field)) {
            throw new InvalidArgumentException('Invalid field rule.');
        }
    }

    public static function allows(array $grants, string $prefix, string $required): bool
    {
        $missing = $required;
        foreach (self::MODES as $mode) {
            if (in_array($prefix.'_'.$mode, $grants, true)) {
                $missing = str_replace(str_split($mode), '', $missing);
            }
        }

        return $missing === '';
    }
}
