using System.Globalization;
using CertScope.Core.Models;

namespace CertScope.Core.Evaluation;

public static class ReportText
{
    public static string Status(CheckStatus status) => status switch
    {
        CheckStatus.Ok => "OK",
        CheckStatus.Expiring => "Expiring",
        CheckStatus.Expired => "Expired",
        CheckStatus.Error => "Error",
        CheckStatus.NotChecked => "Not checked",
        _ => status.ToString()
    };

    public static string Status(CheckStatus status, bool critical)
        => status == CheckStatus.Expiring && critical ? "Critical" : Status(status);

    public static string Status(EndpointCheckResult result) => Status(result.Status, result.IsCritical);

    public static string YesNo(bool? value) => value switch
    {
        true => "Yes",
        false => "No",
        _ => ""
    };

    public static string Days(int? days) => days?.ToString(CultureInfo.InvariantCulture) ?? "";

    public static string Date(DateTimeOffset? value)
        => value?.ToLocalTime().ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) ?? "";

    public static string Timestamp(DateTimeOffset? value)
        => value is null || value.Value == default
            ? ""
            : value.Value.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);

    public static string Mode(TlsProbeMode mode) => mode switch
    {
        TlsProbeMode.Direct => "Direct TLS",
        TlsProbeMode.SmtpStartTls => "STARTTLS (SMTP)",
        TlsProbeMode.ImapStartTls => "STARTTLS (IMAP)",
        TlsProbeMode.Pop3StartTls => "STLS (POP3)",
        TlsProbeMode.RdpTls => "RDP over TLS",
        _ => mode.ToString()
    };

    public static string Thumbprint(string? hex)
    {
        if (string.IsNullOrWhiteSpace(hex))
            return "";
        var compact = hex.Replace(" ", "", StringComparison.Ordinal).ToUpperInvariant();
        if (compact.Length % 2 != 0)
            return compact;
        var groups = new string[compact.Length / 2];
        for (var i = 0; i < groups.Length; i++)
            groups[i] = compact.Substring(i * 2, 2);
        return string.Join(' ', groups);
    }
}
