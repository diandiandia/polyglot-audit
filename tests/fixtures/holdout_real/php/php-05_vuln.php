<?php
// Shape RH-PHP-05: user-influenced key material concatenated into SQL.
final class LeaseStore
{
    private $pdo;

    public function __construct($pdo)
    {
        $this->pdo = $pdo;
    }

    public function lockRow(string $resource, string $owner): void
    {
        $lockKey = $resource . ':' . $owner;
        $this->pdo->query("SELECT id FROM leases WHERE lock_key = '{$lockKey}' FOR UPDATE");
    }
}
