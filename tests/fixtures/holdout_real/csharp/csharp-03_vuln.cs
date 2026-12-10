// Shape RH-CS-03: client-derived relative path truncates a file outside the
// intended root (no containment check).
using System.IO;

internal class ReportStore
{
    private readonly string _root;

    public ReportStore(string root)
    {
        _root = root;
    }

    public void Save(string clientName, string content)
    {
        var path = _root + "\\" + clientName;
        File.WriteAllText(path, content);
    }
}
