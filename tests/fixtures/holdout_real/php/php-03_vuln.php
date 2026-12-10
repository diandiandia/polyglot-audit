<?php
// Shape RH-PHP-03: session-controlled entry reaches a filesystem deletion sink
// without path containment.
final class DraftCleaner
{
    public function purgeDraft(array $session, string $storageRoot): void
    {
        $name = (string) ($session['draft_file'] ?? '');
        if ($name !== '') {
            unlink($storageRoot . '/' . $name);
        }
    }
}
