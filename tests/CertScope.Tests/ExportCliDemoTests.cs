using System.Text;
using CertScope.Core;
using CertScope.Core.Checking;
using CertScope.Core.Cli;
using CertScope.Core.Demo;
using CertScope.Core.Evaluation;
using CertScope.Core.Export;
using CertScope.Core.Models;
using CertScope.Core.Persistence;
using CertScope.Core.Probing;
using CertScope.Core.Store;

namespace CertScope.Tests;

public class ExportCliDemoTests
{
    [Fact]
    public void Csv_escapes_commas_quotes_and_formulas()
    {
        var result = Sample(CheckStatus.Expiring, subject: "=HYPERLINK(\"http://evil\")", sans: "a.example, \"quoted\"");
        var csv = CsvReportExporter.Build(new[] { result });
        Assert.StartsWith("\uFEFFHost,Port,Status,", csv, StringComparison.Ordinal);
        Assert.Contains("'=HYPERLINK", csv, StringComparison.Ordinal);
        Assert.Contains("\"a.example, \"\"quoted\"\"\"", csv, StringComparison.Ordinal);
        Assert.Contains("Critical", csv, StringComparison.Ordinal);
        Assert.DoesNotContain("Expiring", csv, StringComparison.Ordinal);
        Assert.Contains("Yes", csv, StringComparison.Ordinal);
    }

    [Fact]
    public void Html_encodes_markup_and_counts_statuses()
    {
        var results = new[]
        {
            Sample(CheckStatus.Ok, subject: "ok.example"),
            Sample(CheckStatus.Expired, subject: "<script>alert(1)</script>")
        };
        var html = HtmlReportExporter.Build(results, new ThresholdSettings(), DateTimeOffset.UnixEpoch);
        Assert.Contains("&lt;script&gt;alert(1)&lt;/script&gt;", html, StringComparison.Ordinal);
        Assert.DoesNotContain("<script>alert", html, StringComparison.Ordinal);
        Assert.Contains("CertScope", html, StringComparison.Ordinal);
        Assert.Contains(AppInfo.Version, html, StringComparison.Ordinal);
        Assert.Contains("class=\"expired\"", html, StringComparison.Ordinal);
        Assert.Contains("class=\"ok\"", html, StringComparison.Ordinal);
    }

    [Fact]
    public void Critical_window_is_labeled_Critical_and_a_warning_stays_Expiring()
    {
        var critical = Sample(CheckStatus.Expiring, subject: "vpn.example");
        Assert.Equal("Critical", ReportText.Status(critical));
        var warning = new EndpointCheckResult { Status = CheckStatus.Expiring, IsCritical = false, DaysLeft = 16 };
        Assert.Equal("Expiring", ReportText.Status(warning));
        var html = HtmlReportExporter.Build(new[] { critical, warning }, new ThresholdSettings(), DateTimeOffset.UnixEpoch);
        Assert.Contains("class=\"critical\"", html, StringComparison.Ordinal);
        Assert.Contains("class=\"expiring\"", html, StringComparison.Ordinal);
        Assert.Contains(">Critical<", html, StringComparison.Ordinal);
        Assert.Contains(">Expiring<", html, StringComparison.Ordinal);
    }

    [Fact]
    public void App_version_is_1_0_0()
    {
        Assert.Equal("1.0.0", AppInfo.Version);
    }

    [Fact]
    public async Task Help_and_version_exit_zero()
    {
        var help = await Run(new[] { "--help" });
        Assert.Equal(0, help.Code);
        Assert.Contains("--check", help.Stdout, StringComparison.Ordinal);
        Assert.Contains("Exit codes", help.Stdout, StringComparison.Ordinal);
        Assert.Contains(AppInfo.Version, help.Stdout, StringComparison.Ordinal);

        var version = await Run(new[] { "--version" });
        Assert.Equal(0, version.Code);
        Assert.Contains("CertScope 1.0.0", version.Stdout, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(new[] { "--check" }, 2)]
    [InlineData(new[] { "--nope" }, 2)]
    [InlineData(new[] { "--check", "list.txt", "--warn", "soon" }, 2)]
    [InlineData(new[] { "--check", "list.txt", "--critical", "40", "--warn", "30" }, 2)]
    [InlineData(new[] { "--check", "missing.txt" }, 2)]
    [InlineData(new[] { "--check", "empty.txt" }, 2)]
    public async Task Invalid_cli_requests_exit_2(string[] args, int expected)
    {
        var outcome = await Run(args, files: new Dictionary<string, string> { ["empty.txt"] = "# nothing\n\n" });
        Assert.Equal(expected, outcome.Code);
        Assert.False(string.IsNullOrWhiteSpace(outcome.Stderr));
    }

    [Fact]
    public async Task Expiring_or_expired_results_exit_1_and_write_reports()
    {
        var files = new Dictionary<string, string>();
        var checker = new FixedChecker
        {
            Results =
            {
                Sample(CheckStatus.Ok, subject: "ok.example"),
                Sample(CheckStatus.Expiring, subject: "mail.example"),
                Sample(CheckStatus.Error, subject: "down.example")
            }
        };
        var outcome = await Run(
            new[] { "--check", "list.txt", "--csv", "out.csv", "--html", "out.html", "--warn", "14", "--parallel", "3" },
            files,
            checker,
            "portal.example.com\nmail.example.com:587\n");
        Assert.Equal(1, outcome.Code);
        Assert.Equal(14, checker.SeenThresholds!.WarnDays);
        Assert.Equal(3, checker.SeenParallel);
        Assert.Equal(2, checker.SeenTargets!.Count);
        Assert.Contains("1 OK, 1 expiring, 0 expired, 1 errors", outcome.Stdout, StringComparison.Ordinal);
        Assert.StartsWith("\uFEFFHost,", files["out.csv"], StringComparison.Ordinal);
        Assert.Contains("<html", files["out.html"], StringComparison.Ordinal);
    }

    [Fact]
    public async Task Expired_alone_exits_1()
    {
        var checker = new FixedChecker { Results = { Sample(CheckStatus.Expired, subject: "old.example") } };
        var outcome = await Run(new[] { "--check", "list.txt" }, new Dictionary<string, string>(), checker, "old.example\n");
        Assert.Equal(1, outcome.Code);
    }

    [Fact]
    public async Task Errors_without_expiry_exit_3()
    {
        var checker = new FixedChecker { Results = { Sample(CheckStatus.Error, subject: "down.example") } };
        var outcome = await Run(new[] { "--check", "list.txt" }, new Dictionary<string, string>(), checker, "down.example:8443\n");
        Assert.Equal(3, outcome.Code);
    }

    [Fact]
    public async Task All_ok_exits_0()
    {
        var checker = new FixedChecker { Results = { Sample(CheckStatus.Ok, subject: "ok.example") } };
        var outcome = await Run(new[] { "--check", "list.txt", "--timeout", "9" }, new Dictionary<string, string>(), checker, "ok.example\n");
        Assert.Equal(0, outcome.Code);
        Assert.Equal(9, checker.SeenTimeoutSeconds);
    }

    [Fact]
    public async Task Report_write_failure_exits_2()
    {
        var checker = new FixedChecker { Results = { Sample(CheckStatus.Ok, subject: "ok.example") } };
        var outcome = await CliRunner.RunAsync(
            new[] { "--check", "list.txt", "--csv", "denied.csv" },
            new StringWriter(),
            new StringWriter(),
            checker,
            DateTimeOffset.UnixEpoch,
            _ => "ok.example\n",
            (_, _, _) => throw new IOException("disk full"));
        Assert.Equal(2, outcome);
    }

    [Fact]
    public void Settings_round_trip_and_invalid_files_fall_back()
    {
        var path = Path.Combine(Path.GetTempPath(), "certscope-tests", Guid.NewGuid().ToString("N"), "settings.json");
        var settings = new UserSettings { WarnDays = 21, CriticalDays = 5, TimeoutSeconds = 12, MaxParallel = 4 };
        UserSettingsStore.Save(path, settings);
        var loaded = UserSettingsStore.Load(path);
        Assert.Equal(21, loaded.WarnDays);
        Assert.Equal(5, loaded.CriticalDays);
        Assert.Equal(12, loaded.TimeoutSeconds);
        Assert.Equal(4, loaded.MaxParallel);

        File.WriteAllText(path, "{ \"warnDays\": 4, \"criticalDays\": 9 }");
        var fallback = UserSettingsStore.Load(path);
        Assert.Equal(30, fallback.WarnDays);
        Assert.Equal(7, fallback.CriticalDays);
    }

    [Fact]
    public void Demo_snapshot_covers_every_status_without_a_probe()
    {
        var snapshot = DemoCatalog.Create(new DateTimeOffset(2026, 10, 19, 12, 0, 0, TimeSpan.Zero));
        Assert.Contains(snapshot.Results, result => result.Status == CheckStatus.Ok);
        Assert.Contains(snapshot.Results, result => result.Status == CheckStatus.Expiring && result.IsCritical);
        Assert.Contains(snapshot.Results, result => result.Status == CheckStatus.Expiring && !result.IsCritical);
        Assert.Contains(snapshot.Results, result => result.Status == CheckStatus.Expired);
        Assert.Contains(snapshot.Results, result => result.Status == CheckStatus.Error && result.Error.Contains("Timed out", StringComparison.Ordinal));
        Assert.Contains(snapshot.Results, result => result.Problems.Any(problem => problem.Contains("self-signed", StringComparison.OrdinalIgnoreCase)));
        Assert.Contains(snapshot.Results, result => result.Problems.Any(problem => problem.Contains("does not match", StringComparison.Ordinal)));
        Assert.Contains(snapshot.Results, result => result.Problems.Any(problem => problem.Contains("intermediate", StringComparison.OrdinalIgnoreCase)));
        Assert.Contains(snapshot.Results, result => result.Key.StartsWith("ECDSA", StringComparison.Ordinal));
        Assert.Contains(snapshot.Results, result => result.Mode == TlsProbeMode.SmtpStartTls);
        Assert.Contains(snapshot.Results, result => result.Mode == TlsProbeMode.RdpTls);
        Assert.Contains(snapshot.StoreCertificates, record => record.StoreName == "Remote Desktop");
        Assert.Contains(snapshot.StoreCertificates, record => record.StoreName == "WebHosting");
        Assert.Contains(snapshot.StoreCertificates, record => record.StoreName == "Root");
        Assert.Contains(snapshot.StoreCertificates, record => record.Status == CheckStatus.Expired);
        Assert.InRange(snapshot.SuggestedSelection, 0, snapshot.Results.Count - 1);
        Assert.Equal(snapshot.Results.Count, snapshot.Endpoints.Count);
        Assert.All(snapshot.Results, result => Assert.False(string.IsNullOrWhiteSpace(result.Host)));
    }

    [Fact]
    public void Packaged_demo_snapshot_keeps_chain_bytes()
    {
        var snapshot = DemoCatalog.LoadEmbedded();
        Assert.Contains(snapshot.Results, result => result.Status == CheckStatus.Ok);
        Assert.Contains(snapshot.Results, result => result.Key.StartsWith("ECDSA", StringComparison.Ordinal));
        Assert.Contains(snapshot.Results, result => result.Chain.Count >= 3 && result.Chain[0].Certificate.RawData.Length > 100);
        Assert.Contains(snapshot.StoreCertificates, record => record.StoreName == "Root" && record.Certificate.RawData.Length > 100);
    }

    [Fact]
    public void Store_reclassify_follows_the_new_threshold()
    {
        var now = new DateTimeOffset(2026, 10, 19, 12, 0, 0, TimeSpan.Zero);
        var summary = new CertificateSummary
        {
            SubjectCn = "files.example",
            IssuerCn = "Example CA",
            NotBefore = now.AddDays(-10),
            NotAfter = now.AddDays(12),
            ThumbprintSha1 = "AA",
            ThumbprintSha256 = "BB"
        };
        var record = StoreCertificateMapper.FromSummary(summary, "LocalMachine", "My", true, new ThresholdSettings(), now);
        Assert.Equal(CheckStatus.Expiring, record.Status);
        Assert.False(record.IsCritical);
        var again = StoreCertificateMapper.Reclassify(record, new ThresholdSettings { WarnDays = 20, CriticalDays = 14 }, now);
        Assert.Equal(CheckStatus.Expiring, again.Status);
        Assert.True(again.IsCritical);
        Assert.True(again.HasPrivateKey);
    }

    private static EndpointCheckResult Sample(CheckStatus status, string subject, string sans = "a.example")
    {
        var now = new DateTimeOffset(2026, 10, 19, 12, 0, 0, TimeSpan.Zero);
        return new EndpointCheckResult
        {
            Host = subject,
            Port = 443,
            Status = status,
            IsCritical = status is CheckStatus.Expiring or CheckStatus.Expired,
            DaysLeft = status switch
            {
                CheckStatus.Ok => 40,
                CheckStatus.Expiring => 6,
                CheckStatus.Expired => -3,
                _ => null
            },
            Expires = status == CheckStatus.Error ? null : now.AddDays(6),
            SubjectCn = subject,
            Sans = sans,
            Issuer = "Example CA",
            Key = "RSA 2048",
            SignatureAlgorithm = "sha256WithRSAEncryption",
            TlsVersion = "TLS 1.2",
            ChainValid = status != CheckStatus.Error,
            HostnameMatch = status != CheckStatus.Error,
            LastChecked = now,
            Error = status == CheckStatus.Error ? "Timed out after 20 seconds." : "",
            Problems = new[] { status == CheckStatus.Error ? "Timed out after 20 seconds." : "note" },
            ProbeSucceeded = status != CheckStatus.Error
        };
    }

    private static Task<CliOutcome> Run(
        string[] args,
        Dictionary<string, string>? files = null,
        FixedChecker? checker = null,
        string? list = null)
    {
        files ??= new Dictionary<string, string>();
        if (list is not null)
            files["list.txt"] = list;
        checker ??= new FixedChecker();
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        return RunCore(args, files, checker, stdout, stderr);
    }

    private static async Task<CliOutcome> RunCore(
        string[] args,
        Dictionary<string, string> files,
        FixedChecker checker,
        StringWriter stdout,
        StringWriter stderr)
    {
        var code = await CliRunner.RunAsync(
            args,
            stdout,
            stderr,
            checker,
            new DateTimeOffset(2026, 10, 19, 12, 0, 0, TimeSpan.Zero),
            path =>
            {
                if (!files.TryGetValue(path, out var text))
                    throw new FileNotFoundException("missing", path);
                return text;
            },
            (path, content, _) =>
            {
                files[path] = content;
                return Task.CompletedTask;
            });
        return new CliOutcome(code, stdout.ToString(), stderr.ToString());
    }

    private sealed record CliOutcome(int Code, string Stdout, string Stderr);

    private sealed class FixedChecker : IEndpointChecker
    {
        public List<EndpointCheckResult> Results { get; } = new();
        public ThresholdSettings? SeenThresholds { get; private set; }
        public int SeenParallel { get; private set; }
        public int SeenTimeoutSeconds { get; private set; }
        public IReadOnlyList<EndpointTarget>? SeenTargets { get; private set; }

        public Task<IReadOnlyList<EndpointCheckResult>> CheckAllAsync(
            IReadOnlyList<EndpointTarget> targets,
            ThresholdSettings thresholds,
            TimeSpan timeout,
            int maxParallel,
            IProgress<CheckProgress>? progress,
            CancellationToken cancellationToken)
        {
            SeenTargets = targets;
            SeenThresholds = thresholds;
            SeenParallel = maxParallel;
            SeenTimeoutSeconds = (int)timeout.TotalSeconds;
            return Task.FromResult<IReadOnlyList<EndpointCheckResult>>(Results);
        }
    }
}
