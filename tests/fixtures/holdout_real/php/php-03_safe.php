<?php
// Safe counterpart: basename extraction plus extension allowlist and realpath containment.
final class DraftCleaner
{
    public function purgeDraft(array $session, string $storageRoot): void
    {
        $name = basename((string) ($session['draft_file'] ?? ''));
        if ($name === '' || !preg_match('/^[A-Za-z0-9._-]+\.txt$/', $name)) {
            return;
        }
        $target = realpath($storageRoot . '/' . $name);
        $root = realpath($storageRoot);
        if ($target !== false && $root !== false && str_starts_with($target, $root . DIRECTORY_SEPARATOR)) {
            unlink($target);
        }
    }
}
