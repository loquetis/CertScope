using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace CertScope.Core.Certificates;

internal sealed record CertificateSpec
{
    public string CommonName { get; init; } = "test.example";
    public string? Organization { get; init; }
    public string[] DnsNames { get; init; } = Array.Empty<string>();
    public IPAddress[] IpAddresses { get; init; } = Array.Empty<IPAddress>();
    public DateTimeOffset NotBefore { get; init; }
    public DateTimeOffset NotAfter { get; init; }
    public bool IsCertificateAuthority { get; init; }
    public int RsaKeySize { get; init; } = 2048;
    public bool UseEcdsa { get; init; }
    public bool ServerAuthentication { get; init; } = true;
    public X509Certificate2? Issuer { get; init; }
}

internal static class CertificateFactory
{
    // SslStream rejects a certificate whose key object has already been disposed.
    // The table keeps each key alive for as long as its certificate is alive.
    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<X509Certificate2, IDisposable> KeyRoots = new();

    public static X509Certificate2 Create(CertificateSpec spec)
    {
        RSA? rsa = null;
        ECDsa? ecdsa = null;
        X509Certificate2? issued = null;
        X509Certificate2? signed = null;
        var transferred = false;
        try
        {
            var subject = string.IsNullOrWhiteSpace(spec.Organization)
                ? $"CN={spec.CommonName}"
                : $"CN={spec.CommonName}, O={spec.Organization}";

            CertificateRequest request;
            if (spec.UseEcdsa)
            {
                ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                request = new CertificateRequest(subject, ecdsa, HashAlgorithmName.SHA256);
            }
            else
            {
                rsa = CreateRsa(spec.RsaKeySize);
                request = new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            }

            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(
                spec.IsCertificateAuthority,
                false,
                0,
                true));
            request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

            var usage = X509KeyUsageFlags.DigitalSignature;
            if (spec.IsCertificateAuthority)
                usage = X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign;
            else if (!spec.UseEcdsa)
                usage |= X509KeyUsageFlags.KeyEncipherment;
            request.CertificateExtensions.Add(new X509KeyUsageExtension(usage, true));

            if (spec.Issuer is not null)
            {
                var authorityKey = AuthorityKeyIdentifier(spec.Issuer);
                if (authorityKey is not null)
                    request.CertificateExtensions.Add(new X509AuthorityKeyIdentifierExtension(authorityKey, false));
            }

            if (!spec.IsCertificateAuthority && spec.ServerAuthentication)
            {
                var oids = new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") };
                request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(oids, false));
            }

            if (spec.DnsNames.Length > 0 || spec.IpAddresses.Length > 0)
            {
                var san = new SubjectAlternativeNameBuilder();
                foreach (var dns in spec.DnsNames)
                    san.AddDnsName(dns);
                foreach (var ip in spec.IpAddresses)
                    san.AddIpAddress(ip);
                request.CertificateExtensions.Add(san.Build());
            }

            if (spec.Issuer is null)
            {
                signed = request.CreateSelfSigned(spec.NotBefore, spec.NotAfter);
            }
            else
            {
                var serial = RandomNumberGenerator.GetBytes(16);
                serial[0] &= 0x7F;
                var generator = SignatureFor(spec.Issuer);
                issued = request.Create(spec.Issuer.SubjectName, generator, spec.NotBefore, spec.NotAfter, serial);
                signed = spec.UseEcdsa
                    ? issued.CopyWithPrivateKey(ecdsa!)
                    : issued.CopyWithPrivateKey(rsa!);
            }

            var key = (IDisposable?)rsa ?? ecdsa;
            if (key is not null)
                KeyRoots.Add(signed, key);
            transferred = true;
            return signed;
        }
        finally
        {
            issued?.Dispose();
            if (!transferred)
                signed?.Dispose();
            if (!transferred)
            {
                rsa?.Dispose();
                ecdsa?.Dispose();
            }
        }
    }

    public static X509Certificate2 PublicCopy(X509Certificate2 certificate)
        => new(certificate.Export(X509ContentType.Cert));

    private static RSA CreateRsa(int keySize)
    {
        // Wine's CNG provider rejects the key blob .NET uses for RSA.Create() (NTE_INVALID_PARAMETER).
        // The legacy CSP still signs certificates there, and on Linux this type is unavailable.
        if (OperatingSystem.IsWindows())
        {
            try
            {
                return new RSACryptoServiceProvider(keySize);
            }
            catch (Exception ex) when (ex is PlatformNotSupportedException or CryptographicException)
            {
            }
        }

        return RSA.Create(keySize);
    }

    private static X509SignatureGenerator SignatureFor(X509Certificate2 issuer)
    {
        // The generator uses this key while Create runs. Disposing the object returned by
        // GetRSAPrivateKey can invalidate the issuer certificate on some platforms, so it is left alive.
        var rsa = issuer.GetRSAPrivateKey();
        if (rsa is not null)
            return X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pkcs1);
        var ecdsa = issuer.GetECDsaPrivateKey();
        if (ecdsa is not null)
            return X509SignatureGenerator.CreateForECDsa(ecdsa);
        throw new InvalidOperationException("The issuer certificate has no private key.");
    }

    private static byte[]? AuthorityKeyIdentifier(X509Certificate2 issuer)
    {
        foreach (var extension in issuer.Extensions)
        {
            if (extension is not X509SubjectKeyIdentifierExtension subjectKey)
                continue;
            if (string.IsNullOrWhiteSpace(subjectKey.SubjectKeyIdentifier))
                return null;
            var keyId = Convert.FromHexString(subjectKey.SubjectKeyIdentifier.Replace(" ", "", StringComparison.Ordinal));
            if (keyId.Length is 0 or > 127)
                return null;

            // AuthorityKeyIdentifier ::= SEQUENCE { keyIdentifier [0] IMPLICIT OCTET STRING OPTIONAL }
            var encoded = new byte[2 + 2 + keyId.Length];
            encoded[0] = 0x30;
            encoded[1] = (byte)(2 + keyId.Length);
            encoded[2] = 0x80;
            encoded[3] = (byte)keyId.Length;
            keyId.CopyTo(encoded.AsSpan(4));
            return encoded;
        }

        return null;
    }
}
