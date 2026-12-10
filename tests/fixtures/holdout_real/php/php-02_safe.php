<?php
// Safe counterpart: fixed server-side safe list; overrides limited to read verbs.
final class MethodClassifier
{
    private const SAFE_METHODS = ['GET', 'HEAD'];
    private const OVERRIDABLE = ['GET', 'HEAD'];

    private array $overrideHeader;

    public function __construct(array $headers)
    {
        $this->overrideHeader = $headers;
    }

    public function effectiveMethod(string $realMethod): string
    {
        $override = $this->overrideHeader['X-Http-Method'] ?? null;
        if (is_string($override) && in_array(strtoupper($override), self::OVERRIDABLE, true)) {
            return strtoupper($override);
        }
        return $realMethod;
    }

    public function isSafeForCache(string $effective): bool
    {
        return in_array($effective, self::SAFE_METHODS, true);
    }
}
