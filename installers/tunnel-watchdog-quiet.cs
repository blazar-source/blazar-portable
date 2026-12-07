using System;
using System.Diagnostics;
using System.IO;
internal static class QuietWatchdog {
    [STAThread]
    private static int Main(string[] args) {
        if (args.Length != 1 || args[0] != "--watchdog") return 2;
        try {
            string dir = AppDomain.CurrentDomain.BaseDirectory;
            string ps = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
            string script = Path.Combine(dir, "tunnel-task-watchdog.ps1");
            string receipt = Path.Combine(dir, "receipt.json");
            var start = new ProcessStartInfo {
                FileName = ps,
                Arguments = "-NoLogo -NoProfile -NonInteractive -File \"" + script + "\" -Receipt \"" + receipt + "\"",
                WorkingDirectory = dir,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            using (var child = Process.Start(start)) {
                if (child == null) return 3;
                child.WaitForExit();
                return child.ExitCode;
            }
        } catch { return 4; }
    }
}
