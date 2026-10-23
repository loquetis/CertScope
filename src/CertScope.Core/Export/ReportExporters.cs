using System.Globalization;
using System.Net;
using System.Text;
using CertScope.Core.Evaluation;
using CertScope.Core.Models;
using CoreApp = CertScope.Core.AppInfo;

namespace CertScope.Core.Export;

public static class CsvReportExporter
{
    public static readonly string[] Headers =
    {
        "Host", "Port", "Status", "Critical", "DaysLeft", "Expires", "SubjectCN", "SANs", "Issuer",
        "Key", "SignatureAlgorithm", "TlsVersion", "ChainValid", "HostnameMatch", "LastChecked", "Error", "Problems"
    };

    public static string Build(IReadOnlyList<EndpointCheckResult> results)
    {
        var sb = new StringBuilder();
        sb.Append('\uFEFF');
        sb.AppendLine(string.Join(',', Headers));
        foreach (var result in results)
        {
            var cells = new[]
            {
                Text(result.Host),
                result.Port.ToString(CultureInfo.InvariantCulture),
                Text(ReportText.Status(result)),
                result.IsCritical ? "Yes" : "No",
                result.DaysLeft?.ToString(CultureInfo.InvariantCulture) ?? "",
                Text(ReportText.Date(result.Expires)),
                Text(result.SubjectCn),
                Text(result.Sans),
                Text(result.Issuer),
                Text(result.Key),
                Text(result.SignatureAlgorithm),
                Text(result.TlsVersion),
                Text(ReportText.YesNo(result.ChainValid)),
                Text(ReportText.YesNo(result.HostnameMatch)),
                Text(ReportText.Timestamp(result.LastChecked == default ? null : result.LastChecked)),
                Text(result.Error),
                Text(string.Join(" | ", result.Problems))
            };
            sb.AppendLine(string.Join(',', cells));
        }

        return sb.ToString();
    }

    private static string Text(string? value)
    {
        value ??= "";
        if (value.Length > 0 && value[0] is '=' or '+' or '@' or '\t')
            value = "'" + value;
        if (value.Contains('"') || value.Contains(',') || value.Contains('\n') || value.Contains('\r'))
            return "\"" + value.Replace("\"", "\"\"") + "\"";
        return value;
    }
}

public static class HtmlReportExporter
{
    public static string Build(IReadOnlyList<EndpointCheckResult> results, ThresholdSettings thresholds, DateTimeOffset generatedAt)
    {
        var counts = results.GroupBy(result => result.Status).ToDictionary(group => group.Key, group => group.Count());
        int Count(CheckStatus status) => counts.TryGetValue(status, out var value) ? value : 0;
        var sb = new StringBuilder();
        sb.AppendLine("<!DOCTYPE html>");
        sb.AppendLine("<html lang=\"en\">");
        sb.AppendLine("<head>");
        sb.AppendLine("<meta charset=\"utf-8\">");
        sb.AppendLine("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
        sb.Append("<title>CertScope report ").Append(Encode(ReportText.Timestamp(generatedAt))).AppendLine("</title>");
        sb.AppendLine("<style>");
        sb.AppendLine("body{margin:0;background:#f1f5f9;color:#0f172a;font-family:Segoe UI,Tahoma,sans-serif;}");
        sb.AppendLine("header{background:#0b2545;color:#fff;padding:28px 32px;}");
        sb.AppendLine("header h1{margin:0;font-size:28px;} header p{margin:6px 0 0;color:#d2e0ee;}");
        sb.AppendLine("main{padding:24px 32px;}");
        sb.AppendLine(".cards{display:flex;gap:12px;flex-wrap:wrap;}");
        sb.AppendLine(".card{background:#fff;border-radius:10px;padding:14px 16px;min-width:120px;box-shadow:0 1px 2px rgba(15,23,42,.08);}");
        sb.AppendLine(".card b{display:block;font-size:22px;} .muted{color:#475569;font-size:13px;}");
        sb.AppendLine("table{width:100%;border-collapse:collapse;background:#fff;margin-top:18px;}");
        sb.AppendLine("th{text-align:left;background:#e2e8f0;padding:8px;font-size:12px;}");
        sb.AppendLine("td{padding:8px;border-top:1px solid #e2e8f0;font-size:13px;vertical-align:top;}");
        sb.AppendLine(".ok{color:#065f46;font-weight:700;} .expiring{color:#92400e;font-weight:700;}");
        sb.AppendLine(".critical{color:#b91c1c;font-weight:700;}");
        sb.AppendLine(".expired{color:#991b1b;font-weight:700;} .error{color:#475569;font-weight:700;}");
        sb.AppendLine("ul{margin-top:8px;} footer{color:#475569;font-size:12px;margin-top:18px;}");
        sb.AppendLine("</style></head><body>");
        sb.AppendLine("<header><h1>CertScope</h1><p>Certificate report · v");
        sb.Append(Encode(CoreApp.Version));
        sb.Append(" · ");
        sb.Append(Encode(ReportText.Timestamp(generatedAt)));
        sb.AppendLine("</p></header><main>");
        sb.AppendLine("<div class=\"cards\">");
        Card(sb, results.Count.ToString(CultureInfo.InvariantCulture), "Checked");
        var critical = results.Count(result => result.Status == CheckStatus.Expiring && result.IsCritical);
        Card(sb, Count(CheckStatus.Ok).ToString(CultureInfo.InvariantCulture), "OK");
        Card(sb, (Count(CheckStatus.Expiring) - critical).ToString(CultureInfo.InvariantCulture), "Expiring");
        Card(sb, critical.ToString(CultureInfo.InvariantCulture), "Critical");
        Card(sb, Count(CheckStatus.Expired).ToString(CultureInfo.InvariantCulture), "Expired");
        Card(sb, Count(CheckStatus.Error).ToString(CultureInfo.InvariantCulture), "Error");
        sb.AppendLine("</div>");
        sb.Append("<p class=\"muted\">Warning window ")
            .Append(thresholds.WarnDays)
            .Append(" days · critical window ")
            .Append(thresholds.CriticalDays)
            .AppendLine(" days. Revocation (CRL/OCSP) is not checked.</p>");
        sb.AppendLine("<table><thead><tr>");
        foreach (var header in new[] { "Host", "Port", "Status", "Days left", "Expires", "Subject CN", "Issuer", "TLS", "Chain", "Name" })
            sb.Append("<th>").Append(Encode(header)).Append("</th>");
        sb.AppendLine("</tr></thead><tbody>");
        foreach (var result in results)
        {
            sb.Append("<tr><td>").Append(Encode(result.Host)).Append("</td><td>")
                .Append(result.Port).Append("</td><td class=\"").Append(Css(result)).Append("\">")
                .Append(Encode(ReportText.Status(result))).Append("</td><td>")
                .Append(Encode(ReportText.Days(result.DaysLeft))).Append("</td><td>")
                .Append(Encode(ReportText.Date(result.Expires))).Append("</td><td>")
                .Append(Encode(result.SubjectCn)).Append("</td><td>")
                .Append(Encode(result.Issuer)).Append("</td><td>")
                .Append(Encode(result.TlsVersion)).Append("</td><td>")
                .Append(Encode(ReportText.YesNo(result.ChainValid))).Append("</td><td>")
                .Append(Encode(ReportText.YesNo(result.HostnameMatch))).AppendLine("</td></tr>");
        }

        sb.AppendLine("</tbody></table>");
        sb.AppendLine("<h2>Notes</h2><ul>");
        var noted = false;
        foreach (var result in results)
        {
            if (result.Problems.Count == 0 && string.IsNullOrWhiteSpace(result.Error))
                continue;
            noted = true;
            sb.Append("<li><b>").Append(Encode($"{result.Host}:{result.Port}")).Append("</b> — ");
            sb.Append(Encode(result.Problems.Count > 0 ? string.Join(" ", result.Problems) : result.Error));
            sb.AppendLine("</li>");
        }

        if (!noted)
            sb.AppendLine("<li>Every checked endpoint is inside policy.</li>");
        sb.AppendLine("</ul>");
        sb.AppendLine("<footer>CertScope ").Append(Encode(CoreApp.Version)).AppendLine(". Dates are shown in local time.</footer>");
        sb.AppendLine("</main></body></html>");
        return sb.ToString();
    }

    private static void Card(StringBuilder sb, string value, string label)
    {
        sb.Append("<div class=\"card\"><b>").Append(Encode(value)).Append("</b><span class=\"muted\">")
            .Append(Encode(label)).AppendLine("</span></div>");
    }

    private static string Css(EndpointCheckResult result)
    {
        if (result.Status == CheckStatus.Expiring && result.IsCritical)
            return "critical";
        return result.Status switch
        {
            CheckStatus.Ok => "ok",
            CheckStatus.Expiring => "expiring",
            CheckStatus.Expired => "expired",
            _ => "error"
        };
    }

    private static string Encode(string? value) => WebUtility.HtmlEncode(value ?? "");
}

public static class CertificateFileExporter
{
    public static byte[] ToCer(CertificateSummary certificate) => certificate.RawData.ToArray();

    public static string ToPem(CertificateSummary certificate)
    {
        var encoded = Convert.ToBase64String(certificate.RawData);
        var sb = new StringBuilder();
        sb.AppendLine("-----BEGIN CERTIFICATE-----");
        for (var i = 0; i < encoded.Length; i += 64)
        {
            var length = Math.Min(64, encoded.Length - i);
            sb.AppendLine(encoded.Substring(i, length));
        }

        sb.AppendLine("-----END CERTIFICATE-----");
        return sb.ToString();
    }
}
