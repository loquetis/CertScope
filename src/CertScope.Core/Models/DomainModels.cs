using System.Security.Cryptography.X509Certificates;

namespace CertScope.Core.Models;

public enum CheckStatus
{
    NotChecked,
    Ok,
    Expiring,
    Expired,
    Error
}

public enum TlsProbeMode
{
    Direct,
    SmtpStartTls,
    ImapStartTls,
    Pop3StartTls,
    RdpTls
}

public sealed record EndpointTarget(string Host, int Port, TlsProbeMode Mode, string OriginalInput)
{
    public string Endpoint => $"{Host}:{Port}";
}

public sealed class ThresholdSettings
{
    public int WarnDays { get; set; } = 30;
    public int CriticalDays { get; set; } = 7;

    public void Validate()
    {
        if (WarnDays < 0)
            throw new ArgumentOutOfRangeException(nameof(WarnDays), "Warn days cannot be negative.");
        if (CriticalDays < 0)
            throw new ArgumentOutOfRangeException(nameof(CriticalDays), "Critical days cannot be negative.");
        if (CriticalDays > WarnDays)
            throw new ArgumentException("Critical days cannot be greater than warn days.");
    }

    public ThresholdSettings Clone() => new() { WarnDays = WarnDays, CriticalDays = CriticalDays };
}

public sealed class EndpointParseResult
{
    public EndpointParseResult(IReadOnlyList<EndpointTarget> endpoints, IReadOnlyList<string> errors)
    {
        Endpoints = endpoints;
        Errors = errors;
    }

    public IReadOnlyList<EndpointTarget> Endpoints { get; }
    public IReadOnlyList<string> Errors { get; }
}

public sealed class CertificateSummary
{
    public string Subject { get; init; } = "";
    public string SubjectCn { get; init; } = "";
    public string Issuer { get; init; } = "";
    public string IssuerCn { get; init; } = "";
    public DateTimeOffset NotBefore { get; init; }
    public DateTimeOffset NotAfter { get; init; }
    public string ThumbprintSha1 { get; init; } = "";
    public string ThumbprintSha256 { get; init; } = "";
    public string SignatureAlgorithm { get; init; } = "";
    public string KeyDescription { get; init; } = "";
    public string SerialNumber { get; init; } = "";
    public IReadOnlyList<string> Names { get; init; } = Array.Empty<string>();
    public bool IsCertificateAuthority { get; init; }
    public bool SelfSigned { get; init; }
    public byte[] RawData { get; init; } = Array.Empty<byte>();
}

public sealed class ChainLink
{
    public CertificateSummary Certificate { get; init; } = new();
    public IReadOnlyList<string> Notes { get; init; } = Array.Empty<string>();
}

public sealed class EndpointCheckResult
{
    public string Host { get; init; } = "";
    public int Port { get; init; }
    public string OriginalInput { get; init; } = "";
    public TlsProbeMode Mode { get; init; }
    public CheckStatus Status { get; init; }
    public bool IsCritical { get; init; }
    public int? DaysLeft { get; init; }
    public DateTimeOffset? Expires { get; init; }
    public DateTimeOffset? NotBefore { get; init; }
    public string SubjectCn { get; init; } = "";
    public string Subject { get; init; } = "";
    public string Sans { get; init; } = "";
    public string Issuer { get; init; } = "";
    public string Key { get; init; } = "";
    public string SignatureAlgorithm { get; init; } = "";
    public string TlsVersion { get; init; } = "";
    public string CipherSuite { get; init; } = "";
    public bool? ChainValid { get; init; }
    public bool? HostnameMatch { get; init; }
    public DateTimeOffset LastChecked { get; init; }
    public string Error { get; init; } = "";
    public IReadOnlyList<string> TrustProblems { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> Problems { get; init; } = Array.Empty<string>();
    public IReadOnlyList<ChainLink> Chain { get; init; } = Array.Empty<ChainLink>();
    public bool ProbeSucceeded { get; init; }

    public static EndpointCheckResult Pending(EndpointTarget target) => new()
    {
        Host = target.Host,
        Port = target.Port,
        OriginalInput = target.OriginalInput,
        Mode = target.Mode,
        Status = CheckStatus.NotChecked,
        LastChecked = default
    };

    public static EndpointCheckResult Failed(EndpointTarget target, string reason, DateTimeOffset when) => new()
    {
        Host = target.Host,
        Port = target.Port,
        OriginalInput = target.OriginalInput,
        Mode = target.Mode,
        Status = CheckStatus.Error,
        LastChecked = when,
        Error = reason,
        Problems = new[] { reason },
        ProbeSucceeded = false
    };
}

public sealed class StoreCertificateRecord
{
    public string Location { get; init; } = "";
    public string StoreName { get; init; } = "";
    public string SubjectCn { get; init; } = "";
    public string Subject { get; init; } = "";
    public string Issuer { get; init; } = "";
    public DateTimeOffset NotBefore { get; init; }
    public DateTimeOffset Expires { get; init; }
    public int DaysLeft { get; init; }
    public CheckStatus Status { get; init; }
    public bool IsCritical { get; init; }
    public string ThumbprintSha1 { get; init; } = "";
    public string ThumbprintSha256 { get; init; } = "";
    public string Key { get; init; } = "";
    public string SignatureAlgorithm { get; init; } = "";
    public bool HasPrivateKey { get; init; }
    public CertificateSummary Certificate { get; init; } = new();
    public IReadOnlyList<string> TrustProblems { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> Problems { get; init; } = Array.Empty<string>();
}

public sealed class StoreReadResult
{
    public StoreReadResult(IReadOnlyList<StoreCertificateRecord> certificates, IReadOnlyList<string> errors)
    {
        Certificates = certificates;
        Errors = errors;
    }

    public IReadOnlyList<StoreCertificateRecord> Certificates { get; }
    public IReadOnlyList<string> Errors { get; }
}

public readonly record struct CheckProgress(int Completed, int Total, int Index, EndpointCheckResult? Latest);

public sealed class EvaluationTrust
{
    public X509Certificate2Collection? CustomRoots { get; init; }
    public X509Certificate2Collection? ExtraStore { get; init; }
}
