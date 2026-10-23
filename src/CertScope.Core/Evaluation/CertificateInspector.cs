using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using CertScope.Core.Models;

namespace CertScope.Core.Evaluation;

public static class CertificateInspector
{
    private static readonly Dictionary<string, string> SignatureNames = new(StringComparer.Ordinal)
    {
        ["1.2.840.113549.1.1.5"] = "sha1WithRSAEncryption",
        ["1.2.840.113549.1.1.11"] = "sha256WithRSAEncryption",
        ["1.2.840.113549.1.1.12"] = "sha384WithRSAEncryption",
        ["1.2.840.113549.1.1.13"] = "sha512WithRSAEncryption",
        ["1.2.840.113549.1.1.10"] = "RSASSA-PSS",
        ["1.2.840.10045.4.3.2"] = "ecdsa-with-SHA256",
        ["1.2.840.10045.4.3.3"] = "ecdsa-with-SHA384",
        ["1.2.840.10045.4.3.4"] = "ecdsa-with-SHA512",
        ["1.2.840.10040.4.3"] = "dsa-with-SHA1"
    };

    public static CertificateSummary Summarize(X509Certificate2 certificate)
    {
        var names = ReadNames(certificate);
        return new CertificateSummary
        {
            Subject = certificate.Subject,
            SubjectCn = CommonName(certificate, issuer: false),
            Issuer = certificate.Issuer,
            IssuerCn = CommonName(certificate, issuer: true),
            NotBefore = CertTime.Read(certificate.NotBefore),
            NotAfter = CertTime.Read(certificate.NotAfter),
            ThumbprintSha1 = NormalizeHex(certificate.Thumbprint),
            ThumbprintSha256 = NormalizeHex(certificate.GetCertHashString(HashAlgorithmName.SHA256)),
            SignatureAlgorithm = DescribeSignature(certificate),
            KeyDescription = DescribeKey(certificate),
            SerialNumber = NormalizeHex(certificate.SerialNumber),
            Names = names,
            IsCertificateAuthority = IsCertificateAuthority(certificate),
            SelfSigned = IsSelfSigned(certificate),
            RawData = certificate.GetRawCertData()
        };
    }

    public static string CommonName(X509Certificate2 certificate, bool issuer)
    {
        var simple = certificate.GetNameInfo(X509NameType.SimpleName, issuer);
        if (!string.IsNullOrWhiteSpace(simple))
            return simple;
        return issuer ? certificate.Issuer : certificate.Subject;
    }

    public static string DescribeKey(X509Certificate2 certificate)
    {
        using (var rsa = certificate.GetRSAPublicKey())
        {
            if (rsa is not null)
                return $"RSA {rsa.KeySize}";
        }

        using (var ecdsa = certificate.GetECDsaPublicKey())
        {
            if (ecdsa is not null)
                return ecdsa.KeySize > 0 ? $"ECDSA {ecdsa.KeySize}" : "ECDSA";
        }

        using (var dsa = certificate.GetDSAPublicKey())
        {
            if (dsa is not null)
                return $"DSA {dsa.KeySize}";
        }

        var oid = certificate.PublicKey.Oid;
        if (!string.IsNullOrWhiteSpace(oid?.FriendlyName))
            return oid.FriendlyName;
        return oid?.Value ?? "Unknown";
    }

    public static string DescribeSignature(X509Certificate2 certificate)
    {
        var oid = certificate.SignatureAlgorithm;
        if (oid?.Value is not null && SignatureNames.TryGetValue(oid.Value, out var known))
            return known;
        if (!string.IsNullOrWhiteSpace(oid?.FriendlyName))
            return oid.FriendlyName;
        return oid?.Value ?? "";
    }

    public static IReadOnlyList<string> ReadNames(X509Certificate2 certificate)
    {
        var names = new List<string>();
        foreach (var extension in certificate.Extensions)
        {
            if (extension is not X509SubjectAlternativeNameExtension san)
                continue;
            names.AddRange(san.EnumerateDnsNames());
            foreach (var ip in san.EnumerateIPAddresses())
                names.Add(ip.ToString());
        }

        return names;
    }

    public static bool IsCertificateAuthority(X509Certificate2 certificate)
    {
        foreach (var extension in certificate.Extensions)
        {
            if (extension is X509BasicConstraintsExtension basic)
                return basic.CertificateAuthority;
        }

        return false;
    }

    public static bool IsSelfSigned(X509Certificate2 certificate)
        => certificate.SubjectName.RawData.SequenceEqual(certificate.IssuerName.RawData);

    public static string NormalizeHex(string? hex)
        => string.IsNullOrWhiteSpace(hex)
            ? ""
            : hex.Replace(" ", "", StringComparison.Ordinal).ToUpperInvariant();
}

public static class CertTime
{
    public static DateTimeOffset Read(DateTime value) => value.Kind switch
    {
        DateTimeKind.Utc => new DateTimeOffset(value, TimeSpan.Zero),
        DateTimeKind.Local => new DateTimeOffset(value),
        _ => new DateTimeOffset(DateTime.SpecifyKind(value, DateTimeKind.Utc), TimeSpan.Zero)
    };
}
