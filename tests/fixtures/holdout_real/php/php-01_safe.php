<?php
// Safe counterpart: tenant header is matched against a server-side allowlist.
declare(strict_types=1);

final class TenantGate
{
    private const KNOWN_TENANTS = ['acme', 'globex', 'default'];

    public function resolveTenant(array $headers): string
    {
        $candidate = (string) ($headers['X-Tenant-Id'] ?? 'default');
        if (!in_array($candidate, self::KNOWN_TENANTS, true)) {
            return 'default';
        }
        return $candidate;
    }

    public function isAllowed(array $headers, string $resourceTenant): bool
    {
        return $this->resolveTenant($headers) === $resourceTenant;
    }
}
