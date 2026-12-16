<?php

namespace Tests\Unit\Rules;

use App\Rules\RedirectUri;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Tests\TestCase;

class RedirectUriTest extends TestCase
{
    /**
     * @return array<string, array{string, bool, bool}>
     */
    public static function uris(): array
    {
        return [
            'https public' => ['https://app.example.com/cb', true, true],
            'https confidential' => ['https://app.example.com/cb', false, true],
            'http localhost' => ['http://localhost:3000/callback', false, true],
            'fragment' => ['https://app.example.com/cb#x', false, false],
            'reverse domain public' => ['com.example.app:/oauth/cb', true, true],
            'reverse domain confidential' => ['com.example.app:/oauth/cb', false, false],
            'not reverse domain' => ['myapp://cb', true, false],
            'javascript public' => ['javascript:alert(1)', true, false],
            'javascript confidential' => ['javascript:alert(1)', false, false],
            'data' => ['data:text/html,x', true, false],
            'file' => ['file:///etc/passwd', true, false],
            'vbscript' => ['vbscript:x', true, false],
            'comma' => ['https://a.example.com/cb,https://b.example.com/cb', false, false],
            'malformed' => ['not a url', false, false],
        ];
    }

    #[Test]
    #[DataProvider('uris')]
    public function it_applies_the_redirect_uri_rule(string $uri, bool $allowCustomScheme, bool $passes): void
    {
        $failures = [];
        (new RedirectUri($allowCustomScheme))->validate('uri', $uri, function (string $message) use (&$failures): void {
            $failures[] = $message;
        });

        $this->assertSame($passes, $failures === [], implode(' ', $failures));
    }

    #[Test]
    public function it_refuses_a_uri_longer_than_2048_characters(): void
    {
        $uri = 'https://example.com/'.str_repeat('a', 2029);
        $this->assertSame(2049, strlen($uri));

        $failures = [];
        (new RedirectUri(false))->validate('uri', $uri, function (string $message) use (&$failures): void {
            $failures[] = $message;
        });

        $this->assertNotEmpty($failures);
    }

    #[Test]
    public function it_reports_the_valid_url_message_for_a_malformed_uri(): void
    {
        $failures = [];
        (new RedirectUri(false))->validate('uri', 'not a url', function (string $message) use (&$failures): void {
            $failures[] = $message;
        });

        $this->assertSame(['The :attribute field must be a valid URL.'], $failures);
    }
}
