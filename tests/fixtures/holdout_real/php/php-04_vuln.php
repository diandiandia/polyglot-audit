<?php
// Shape RH-PHP-04: library default config switches response semantics on
// without operator opt-in (empty-body send skips length framing).
final class ResponseSender
{
    private array $config;

    public function __construct(array $config = [])
    {
        $this->config = $config + ['auto_empty_body' => true];
    }

    public function send($body, int $status): string
    {
        $head = "HTTP/1.1 {$status}\r\n";
        if ($this->config['auto_empty_body'] && $status >= 100 && $status < 200) {
            return $head . "\r\n"; // body dropped silently, no Content-Length
        }
        return $head . 'Content-Length: ' . strlen((string) $body) . "\r\n\r\n" . $body;
    }
}
