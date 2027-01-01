<?php

namespace App\Console\Commands;

use App\Services\Authentication\ApplicationKeyRotation;
use Illuminate\Console\Command;

final class RotateApplicationKeyCommand extends Command
{
    protected $signature = 'infra:rotate-app-key';

    protected $description = 'Inspect, rotate or verify Auth envelopes via private JSON stdin while writers are stopped';

    public function handle(ApplicationKeyRotation $rotation): int
    {
        $input = $this->input->getStream() ?? STDIN;
        $result = $rotation->run((string) stream_get_contents($input, 1025));
        $this->line(json_encode($result, JSON_THROW_ON_ERROR));

        return $result['ok'] ? self::SUCCESS : self::FAILURE;
    }
}
