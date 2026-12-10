<?php
// Shape RH-PHP-02: request-controlled value widens the "safe method" class,
// which downstream code uses to grant cacheability/conditional handling.
final class MethodClassifier
{
    private array $overrideHeader;

    public function __construct(array $headers)
    {
        $this->overrideHeader = $headers;
    }

    public function effectiveMethod(string $realMethod): string
    {
        $override = $this->overrideHeader['X-Http-Method'] ?? null;
        if (is_string($override) && $override !== '' && ctype_alpha($override)) {
            return $override; // attacker picks any alphabetic method token
        }
        return $realMethod;
    }

    public function isSafeForCache(string $effective): bool
    {
        // Client-controlled token decides cacheability.
        return in_array($effective, ['GET', 'HEAD', $effective], true);
    }
}
