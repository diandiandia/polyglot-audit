<?php
// Safe counterpart: parameterized statement.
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
        $stmt = $this->pdo->prepare('SELECT id FROM leases WHERE lock_key = :lock_key FOR UPDATE');
        $stmt->execute(['lock_key' => $lockKey]);
    }
}
