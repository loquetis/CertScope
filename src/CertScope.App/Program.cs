using System.Runtime.InteropServices;
using CertScope.Core;
using CertScope.Core.Checking;
using CertScope.Core.Cli;
using CertScope.Core.Probing;

namespace CertScope.App;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        if (WantsCommandLine(args))
        {
            EnsureConsole();
            var checker = new EndpointCheckService(new TlsEndpointProbe());
            return CliRunner.RunAsync(args, Console.Out, Console.Error, checker, DateTimeOffset.UtcNow)
                .GetAwaiter()
                .GetResult();
        }

        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
        Application.ThreadException += (_, eventArgs) => ReportFailure(eventArgs.Exception);
        AppDomain.CurrentDomain.UnhandledException += (_, eventArgs) =>
        {
            if (eventArgs.ExceptionObject is Exception exception)
                ReportFailure(exception);
        };
        try
        {
            ApplicationConfiguration.Initialize();
            Application.Run(new MainForm(IsDemo(args)));
            return 0;
        }
        catch (Exception ex)
        {
            ReportFailure(ex);
            return 1;
        }
    }

    private static void ReportFailure(Exception exception)
    {
        var text = exception.ToString();
        try
        {
            File.WriteAllText(Path.Combine(Path.GetTempPath(), "CertScope-error.txt"), text);
        }
        catch (Exception)
        {
            // The temp directory is optional. The message box still reports the failure.
        }

        try
        {
            MessageBox.Show(text, AppInfo.Name, MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
        catch (Exception)
        {
            Console.Error.WriteLine(text);
        }
    }

    private static bool IsDemo(string[] args)
        => args.Any(arg => arg.Equals("--demo", StringComparison.OrdinalIgnoreCase));

    private static bool WantsCommandLine(string[] args)
        => args.Length > 0 && !args.All(arg => arg.Equals("--demo", StringComparison.OrdinalIgnoreCase));

    private static void EnsureConsole()
    {
        if (!OperatingSystem.IsWindows())
            return;
        if (!AttachConsole(AttachParentProcess))
            AllocConsole();
        Console.SetOut(new StreamWriter(Console.OpenStandardOutput()) { AutoFlush = true });
        Console.SetError(new StreamWriter(Console.OpenStandardError()) { AutoFlush = true });
    }

    private const int AttachParentProcess = -1;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AttachConsole(int processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AllocConsole();
}
