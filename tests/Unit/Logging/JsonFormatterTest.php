<?php

namespace Tests\Unit\Logging;

use DateTimeImmutable;
use Illuminate\Support\Facades\Log;
use Monolog\Formatter\JsonFormatter;
use Monolog\Level;
use Monolog\LogRecord;
use PHPUnit\Framework\Attributes\Test;
use Tests\TestCase;

class JsonFormatterTest extends TestCase
{
    #[Test]
    public function the_audit_channel_writes_json_with_microsecond_timestamps(): void
    {
        $formatter = Log::channel('audit')->getHandlers()[0]->getFormatter();

        $this->assertInstanceOf(JsonFormatter::class, $formatter);
        $line = $formatter->format(new LogRecord(
            datetime: new DateTimeImmutable('2026-12-17 10:00:00.123456'),
            channel: 'audit',
            level: Level::Info,
            message: 'Audit entry',
        ));
        $this->assertSame('2026-12-17 10:00:00.123456', json_decode($line, true)['datetime']);
    }
}
