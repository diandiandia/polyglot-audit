// Safe counterpart: ArgumentList quoting plus path validation.
using System.Diagnostics;

internal class ToolRunner
{
    public void RunTool(string requestedPath, string mode)
    {
        if (!System.IO.File.Exists(requestedPath))
        {
            throw new System.IO.FileNotFoundException();
        }

        var info = new ProcessStartInfo("tool.exe")
        {
            UseShellExecute = false,
        };
        info.ArgumentList.Add(requestedPath);
        info.ArgumentList.Add("--mode=" + mode);
        Process.Start(info);
    }
}
