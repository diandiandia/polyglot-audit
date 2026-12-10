// Safe counterpart: full-path containment check before truncating write.
using System;
using System.IO;

internal class ReportStore
{
    private readonly string _root;

    public ReportStore(string root)
    {
        _root = Path.GetFullPath(root);
    }

    public void Save(string clientName, string content)
    {
        var candidate = Path.Combine(_root, clientName);
        var full = Path.GetFullPath(candidate);
        if (!full.StartsWith(_root + Path.DirectorySeparatorChar, StringComparison.Ordinal))
        {
            throw new UnauthorizedAccessException();
        }

        File.WriteAllText(full, content);
    }
}
