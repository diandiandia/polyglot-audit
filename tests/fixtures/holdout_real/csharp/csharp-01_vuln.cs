// Shape RH-CS-01: derived path forwarded into a process invocation without
// argument escaping (injected switches).
using System.Diagnostics;

internal class ToolRunner
{
    public void RunTool(string requestedPath, string mode)
    {
        var info = new ProcessStartInfo("tool.exe", requestedPath + " --mode=" + mode)
        {
            UseShellExecute = false,
        };
        Process.Start(info);
    }
}
