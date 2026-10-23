using System.Globalization;
using System.Text;
using CertScope.Core.Checking;
using CertScope.Core.Evaluation;
using CertScope.Core.Export;
using CertScope.Core.Models;
using CertScope.Core.Parsing;

namespace CertScope.Core.Cli;

public sealed class CliRequest
{
    public string ListPath { get; init; } = "";
    public string? CsvPath { get; init; }
    public string? HtmlPath { get; init; }
    public int WarnDays { get; init; } = 30;
    public int CriticalDays { get; init; } = 7;
    public int TimeoutSeconds { get; init; } = 20;
    public int MaxParallel { get; init; } = 8;
}

public static class CliRunner
{
    public static string HelpText() =>
        $"""
        {AppInfo.Name} {AppInfo.Version}
        {AppInfo.Tagline}

        Usage:
          CertScope.exe --check <list.txt> [--csv <out.csv>] [--html <out.html>]
                        [--warn <days>] [--critical <days>] [--timeout <seconds>] [--parallel <n>]

        Options:
          --check <file>       Endpoint list (.txt or .csv). Required.
          --csv <file>         Write the results as CSV.
          --html <file>        Write an HTML report.
          --warn <days>        Warning window. Default 30. Certificates inside it are Expiring.
          --critical <days>    Critical window. Default 7. Shown as Critical. Must be less than or equal to --warn.
          --timeout <seconds> Per-endpoint timeout. Default 20.
          --parallel <n>       How many checks run at once. Default 8.
          --version            Print the version and exit.
          --help               Show this help.

        List file:
          One host, host:port, or URL per line. Blank lines and lines starting with # are ignored.
          Port 443 is assumed. Ports 25 and 587 use SMTP STARTTLS, 143 uses IMAP STARTTLS,
          110 uses POP3 STLS, and 3389 uses RDP TLS negotiation. Other ports, including 636,
          993, 995, and 8443, use direct TLS. A CSV file may use the columns host,port,mode.

        Exit codes:
          0  Every endpoint is OK.
          1  At least one certificate is expiring or has expired.
          2  The command line or an input/output file is invalid.
          3  At least one endpoint could not be checked, and none are expiring or expired.

        Task Scheduler:
          Program:    C:\Tools\CertScope.exe
          Arguments:  --check C:\Tools\endpoints.txt --csv C:\Tools\reports\certs.csv --warn 30 --critical 7
          A nonzero last result means the job should alert.
        """;

    public static bool TryParse(string[] args, out CliRequest? request, out bool help, out bool version, out string error)
    {
        request = null;
        help = false;
        version = false;
        error = "";
        string? list = null;
        string? csv = null;
        string? html = null;
        var warn = 30;
        var critical = 7;
        var timeout = 20;
        var parallel = 8;

        try
        {
            for (var i = 0; i < args.Length; i++)
            {
                var arg = args[i];
                if (arg is "--help" or "-h" or "/?")
                {
                    help = true;
                    return false;
                }

                if (arg is "--version" or "-v")
                {
                    version = true;
                    return false;
                }

                if (Take(arg, "--check", args, ref i, out var value))
                    list = value;
                else if (Take(arg, "--csv", args, ref i, out value))
                    csv = value;
                else if (Take(arg, "--html", args, ref i, out value))
                    html = value;
                else if (Take(arg, "--warn", args, ref i, out value))
                    warn = ParseInt(value, "--warn");
                else if (Take(arg, "--critical", args, ref i, out value))
                    critical = ParseInt(value, "--critical");
                else if (Take(arg, "--timeout", args, ref i, out value))
                    timeout = ParseInt(value, "--timeout");
                else if (Take(arg, "--parallel", args, ref i, out value))
                    parallel = ParseInt(value, "--parallel");
                else
                    throw new FormatException($"Unknown argument \"{arg}\".");
            }
        }
        catch (FormatException ex)
        {
            error = ex.Message;
            return false;
        }

        if (string.IsNullOrWhiteSpace(list))
        {
            error = "Specify --check and a list file.";
            return false;
        }

        try
        {
            var settings = new Persistence.UserSettings
            {
                WarnDays = warn,
                CriticalDays = critical,
                TimeoutSeconds = timeout,
                MaxParallel = parallel
            };
            settings.Validate();
        }
        catch (Exception ex) when (ex is ArgumentException)
        {
            error = ex.Message;
            return false;
        }

        request = new CliRequest
        {
            ListPath = list,
            CsvPath = csv,
            HtmlPath = html,
            WarnDays = warn,
            CriticalDays = critical,
            TimeoutSeconds = timeout,
            MaxParallel = parallel
        };
        return true;
    }

    public static async Task<int> RunAsync(
        string[] args,
        TextWriter stdout,
        TextWriter stderr,
        IEndpointChecker checker,
        DateTimeOffset now,
        Func<string, string>? readAllText = null,
        Func<string, string, Encoding, Task>? writeAllText = null,
        CancellationToken cancellationToken = default)
    {
        readAllText ??= File.ReadAllText;
        writeAllText ??= (path, content, encoding) => File.WriteAllTextAsync(path, content, encoding, cancellationToken);

        if (!TryParse(args, out var request, out var help, out var version, out var error))
        {
            if (help)
            {
                await stdout.WriteLineAsync(HelpText()).ConfigureAwait(false);
                return 0;
            }

            if (version)
            {
                await stdout.WriteLineAsync($"{AppInfo.Name} {AppInfo.Version}").ConfigureAwait(false);
                return 0;
            }

            await stderr.WriteLineAsync(error).ConfigureAwait(false);
            await stderr.WriteLineAsync().ConfigureAwait(false);
            await stderr.WriteLineAsync(HelpText()).ConfigureAwait(false);
            return 2;
        }

        var command = request ?? throw new InvalidOperationException("The command line parsed without a request.");
        string text;
        try
        {
            text = readAllText(command.ListPath);
        }
        catch (Exception ex)
        {
            await stderr.WriteLineAsync($"Could not read {command.ListPath}. {ex.Message}").ConfigureAwait(false);
            return 2;
        }

        var parsed = EndpointParser.ParseList(text);
        foreach (var parseError in parsed.Errors)
            await stderr.WriteLineAsync(parseError).ConfigureAwait(false);
        if (parsed.Endpoints.Count == 0)
        {
            await stderr.WriteLineAsync("No endpoints to check.").ConfigureAwait(false);
            return 2;
        }

        var thresholds = new ThresholdSettings
        {
            WarnDays = command.WarnDays,
            CriticalDays = command.CriticalDays
        };

        IReadOnlyList<EndpointCheckResult> results;
        try
        {
            results = await checker.CheckAllAsync(
                parsed.Endpoints,
                thresholds,
                TimeSpan.FromSeconds(command.TimeoutSeconds),
                command.MaxParallel,
                progress: null,
                cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            await stderr.WriteLineAsync(ex.Message).ConfigureAwait(false);
            return 2;
        }

        await WriteTableAsync(stdout, results).ConfigureAwait(false);
        var expiring = results.Count(result => result.Status == CheckStatus.Expiring);
        var expired = results.Count(result => result.Status == CheckStatus.Expired);
        var errors = results.Count(result => result.Status == CheckStatus.Error);
        var ok = results.Count(result => result.Status == CheckStatus.Ok);
        await stdout.WriteLineAsync().ConfigureAwait(false);
        await stdout.WriteLineAsync($"Checked {results.Count} endpoints: {ok} OK, {expiring} expiring, {expired} expired, {errors} errors.").ConfigureAwait(false);

        try
        {
            var utf8 = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
            if (!string.IsNullOrWhiteSpace(command.CsvPath))
                await writeAllText(command.CsvPath, CsvReportExporter.Build(results), utf8).ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(command.HtmlPath))
                await writeAllText(command.HtmlPath, HtmlReportExporter.Build(results, thresholds, now), utf8).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            await stderr.WriteLineAsync($"Could not write the report. {ex.Message}").ConfigureAwait(false);
            return 2;
        }

        if (expiring + expired > 0)
            return 1;
        if (errors > 0)
            return 3;
        return 0;
    }

    private static async Task WriteTableAsync(TextWriter stdout, IReadOnlyList<EndpointCheckResult> results)
    {
        await stdout.WriteLineAsync($"{"Host",-42} {"Port",5} {"Status",-10} {"Days",5}  Expires").ConfigureAwait(false);
        foreach (var result in results)
        {
            var host = result.Host.Length <= 42 ? result.Host : result.Host[..41] + "…";
            var days = ReportText.Days(result.DaysLeft);
            await stdout.WriteLineAsync(
                $"{host,-42} {result.Port,5} {ReportText.Status(result),-10} {days,5}  {ReportText.Date(result.Expires)}")
                .ConfigureAwait(false);
        }
    }

    private static bool Take(string arg, string name, string[] args, ref int index, out string value)
    {
        var prefix = name + "=";
        if (arg.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            value = arg[prefix.Length..];
            if (value.Length == 0)
                throw new FormatException($"Missing a value for {name}.");
            return true;
        }

        if (!arg.Equals(name, StringComparison.OrdinalIgnoreCase))
        {
            value = "";
            return false;
        }

        if (index + 1 >= args.Length || args[index + 1].StartsWith('-'))
            throw new FormatException($"Missing a value for {name}.");
        value = args[++index];
        return true;
    }

    private static int ParseInt(string text, string name)
    {
        if (!int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var value))
            throw new FormatException($"{name} expects a whole number, not \"{text}\".");
        return value;
    }
}
