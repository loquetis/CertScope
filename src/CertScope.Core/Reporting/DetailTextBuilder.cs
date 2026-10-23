using System.Text;
using CertScope.Core.Evaluation;
using CertScope.Core.Models;

namespace CertScope.Core.Reporting;

public static class DetailTextBuilder
{
    public static string Build(EndpointCheckResult result)
    {
        var sb = new StringBuilder();
        sb.Append(result.Host);
        if (result.Port > 0)
            sb.Append(':').Append(result.Port);
        sb.AppendLine();
        sb.Append("Status: ").AppendLine(ReportText.Status(result));

        if (result.DaysLeft is int days)
            sb.Append("Days left: ").Append(days).AppendLine();
        if (result.Expires is DateTimeOffset expires)
            sb.Append("Expires: ").Append(ReportText.Date(expires)).AppendLine();
        if (!string.IsNullOrWhiteSpace(result.SubjectCn))
            sb.Append("Subject CN: ").AppendLine(result.SubjectCn);
        if (!string.IsNullOrWhiteSpace(result.Subject) && result.Subject != result.SubjectCn)
            sb.Append("Subject: ").AppendLine(result.Subject);
        if (!string.IsNullOrWhiteSpace(result.Sans))
            sb.Append("SANs: ").AppendLine(result.Sans);
        if (!string.IsNullOrWhiteSpace(result.Issuer))
            sb.Append("Issuer: ").AppendLine(result.Issuer);
        if (!string.IsNullOrWhiteSpace(result.Key))
            sb.Append("Key: ").AppendLine(result.Key);
        if (!string.IsNullOrWhiteSpace(result.SignatureAlgorithm))
            sb.Append("Signature: ").AppendLine(result.SignatureAlgorithm);

        var connected = new List<string>();
        if (result.ProbeSucceeded)
            connected.Add(ReportText.Mode(result.Mode));
        if (!string.IsNullOrWhiteSpace(result.TlsVersion))
            connected.Add(result.TlsVersion);
        if (!string.IsNullOrWhiteSpace(result.CipherSuite))
            connected.Add(result.CipherSuite);
        if (connected.Count > 0)
            sb.Append("Connection: ").AppendJoin(" · ", connected).AppendLine();

        if (result.ChainValid is bool chain)
            sb.Append("Chain valid: ").AppendLine(ReportText.YesNo(chain));
        if (result.HostnameMatch is bool hostname)
            sb.Append("Hostname match: ").AppendLine(ReportText.YesNo(hostname));
        if (result.LastChecked != default)
            sb.Append("Last checked: ").AppendLine(ReportText.Timestamp(result.LastChecked));

        if (result.Problems.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine("What this means");
            foreach (var problem in result.Problems)
                sb.Append("• ").AppendLine(problem);
        }
        else if (!string.IsNullOrWhiteSpace(result.Error))
        {
            sb.AppendLine();
            sb.AppendLine(result.Error);
        }

        if (result.Chain.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine("Chain");
            for (var i = 0; i < result.Chain.Count; i++)
            {
                var link = result.Chain[i];
                var certificate = link.Certificate;
                sb.Append(i + 1).Append(". ").Append(Role(link, i)).Append(" — ").AppendLine(certificate.SubjectCn);
                sb.Append("   Subject: ").AppendLine(certificate.Subject);
                sb.Append("   Issuer: ").AppendLine(certificate.Issuer);
                sb.Append("   Valid: ").Append(ReportText.Date(certificate.NotBefore))
                    .Append(" → ").AppendLine(ReportText.Date(certificate.NotAfter));
                sb.Append("   SHA-1: ").AppendLine(ReportText.Thumbprint(certificate.ThumbprintSha1));
                sb.Append("   SHA-256: ").AppendLine(ReportText.Thumbprint(certificate.ThumbprintSha256));
                if (!string.IsNullOrWhiteSpace(certificate.KeyDescription))
                    sb.Append("   Key: ").AppendLine(certificate.KeyDescription);
                if (!string.IsNullOrWhiteSpace(certificate.SignatureAlgorithm))
                    sb.Append("   Signature: ").AppendLine(certificate.SignatureAlgorithm);
                if (!string.IsNullOrWhiteSpace(certificate.SerialNumber))
                    sb.Append("   Serial: ").AppendLine(ReportText.Thumbprint(certificate.SerialNumber));
                var names = string.Join(", ", certificate.Names);
                if (names.Length > 0)
                    sb.Append("   Names: ").AppendLine(names);
                foreach (var note in link.Notes)
                    sb.Append("   Note: ").AppendLine(note);
            }
        }

        return sb.ToString();
    }

    private static string Role(ChainLink link, int index)
    {
        if (index == 0)
            return "Leaf";
        if (link.Certificate.IsCertificateAuthority && link.Certificate.SelfSigned)
            return "Root";
        if (link.Certificate.IsCertificateAuthority)
            return "Intermediate";
        return "Certificate";
    }
}
