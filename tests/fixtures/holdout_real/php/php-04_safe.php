<?php
// Safe counterpart: special framing requires explicit operator opt-in.
final class ResponseSender
{
    private array $config;

    public function __construct(array $config = [])
    {
        $this->config = $config + ['auto_empty_body' => false, 'allow_bodyless_1xx' => false];
    }

    public function send($body, int $status): string
    {
        $head = "HTTP/1.1 {$status}\r\n";
        $bodyless = $this->config['allow_bodyless_1xx']
            && ($this->config['auto_empty_body'] ?? false)
            && $status >= 100 && $status < 200;
        if ($bodyless) {
            return $head . "\r\n";
        }
        return $head . 'Content-Length: ' . strlen((string) $body) . "\r\n\r\n" . $body;
    }
}
