<?php
// Shape RH-PHP-01: attacker-supplied header consumed directly as an
// authorization/tenant decision input (no allowlist).
declare(strict_types=1);

final class TenantGate
{
    public function resolveTenant(array $headers): string
    {
        $tenant = $headers['X-Tenant-Id'] ?? 'default';
        // Attacker chooses the tenant by setting the header.
        return $tenant;
    }

    public function isAllowed(array $headers, string $resourceTenant): bool
    {
        return $this->resolveTenant($headers) === $resourceTenant || $this->resolveTenant($headers) !== '';
    }
}
