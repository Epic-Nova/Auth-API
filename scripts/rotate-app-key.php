<?php

namespace App\Services\Authentication;

use Illuminate\Contracts\Console\Kernel;

// The coordinator may prepend ApplicationKeyRotation for an older installation.
$level = ob_get_level();
ob_start();
try {
    require 'vendor/autoload.php';
    $application = require 'bootstrap/app.php';
    $application->make(Kernel::class)->bootstrap();
    $result = (new ApplicationKeyRotation)->run((string) stream_get_contents(STDIN, 1025));
} catch (\Throwable) {
    $result = ['ok' => false, 'blockers' => ['unavailable']];
} finally {
    while (ob_get_level() > $level) {
        ob_end_clean();
    }
}

fwrite(STDOUT, json_encode($result, JSON_THROW_ON_ERROR).PHP_EOL);
exit($result['ok'] ? 0 : 1);
