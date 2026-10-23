using System.Security.Cryptography.X509Certificates;
using CertScope.Core.Certificates;
using CertScope.Core.Evaluation;
using CertScope.Core.Export;
using CertScope.Core.Models;
using CertScope.Core.Probing;
using CertScope.Core.Reporting;

namespace CertScope.Tests;

public sealed class CertificateEvaluationTests : IClassFixture<CertificateEvaluationTests.Bundle>
{
    private readonly Bundle _bundle;

    public CertificateEvaluationTests(Bundle bundle) => _bundle = bundle;

    [Fact]
    public void Trusted_chain_is_ok_and_describes_the_leaf()
    {
        var result = Evaluate(_bundle.Leaf, "www.example.com", 443, _bundle.Trust, _bundle.Intermediate, _bundle.Root);
        Assert.Equal(CheckStatus.Ok, result.Status);
        Assert.False(result.IsCritical);
        Assert.Equal(40, result.DaysLeft);
        Assert.Equal("www.example.com", result.SubjectCn);
        Assert.Contains("www.example.com", result.Sans, StringComparison.Ordinal);
        Assert.Contains("example.com", result.Sans, StringComparison.Ordinal);
        Assert.Equal("Example Issuing CA", result.Issuer);
        Assert.Equal("RSA 2048", result.Key);
        Assert.Equal("sha256WithRSAEncryption", result.SignatureAlgorithm);
        Assert.Equal("TLS 1.3", result.TlsVersion);
        Assert.True(result.ChainValid);
        Assert.True(result.HostnameMatch);
        Assert.Equal(3, result.Chain.Count);
        Assert.Equal(40, result.Chain[0].Certificate.ThumbprintSha1.Length);
        Assert.Equal(64, result.Chain[0].Certificate.ThumbprintSha256.Length);
        Assert.Contains("outside the 30-day warning window", string.Join(" ", result.Problems), StringComparison.Ordinal);
        var details = DetailTextBuilder.Build(result);
        Assert.Contains("SHA-256:", details, StringComparison.Ordinal);
        Assert.Contains("What this means", details, StringComparison.Ordinal);
        Assert.Contains("Leaf", details, StringComparison.Ordinal);
        Assert.Contains("Root", details, StringComparison.Ordinal);
    }

    [Fact]
    public void Ecdsa_leaf_reports_the_key_type()
    {
        var result = Evaluate(_bundle.Ecdsa, "ecdsa.example.com", 443, _bundle.Trust, _bundle.Intermediate, _bundle.Root);
        Assert.StartsWith("ECDSA", result.Key, StringComparison.Ordinal);
        Assert.True(result.ChainValid);
        Assert.Equal(CheckStatus.Ok, result.Status);
    }

    [Fact]
    public void Expiring_certificate_inside_seven_days_is_critical()
    {
        var result = Evaluate(_bundle.CriticalLeaf, "critical.example.com", 443, _bundle.Trust, _bundle.Intermediate, _bundle.Root);
        Assert.Equal(CheckStatus.Expiring, result.Status);
        Assert.True(result.IsCritical);
        Assert.Equal(4, result.DaysLeft);
        Assert.Contains("critical window", string.Join(" ", result.Problems), StringComparison.Ordinal);
    }

    [Fact]
    public void Expiring_certificate_outside_the_critical_window_is_a_warning()
    {
        var result = Evaluate(_bundle.WarningLeaf, "warn.example.com", 443, _bundle.Trust, _bundle.Intermediate, _bundle.Root);
        Assert.Equal(CheckStatus.Expiring, result.Status);
        Assert.False(result.IsCritical);
        Assert.Equal(16, result.DaysLeft);
    }

    [Fact]
    public void Expired_leaf_stays_expired_and_the_chain_can_still_be_trusted()
    {
        var result = Evaluate(_bundle.ExpiredLeaf, "expired.example.com", 443, _bundle.Trust, _bundle.Intermediate, _bundle.Root);
        Assert.Equal(CheckStatus.Expired, result.Status);
        Assert.True(result.ChainValid);
        Assert.True(result.DaysLeft < 0);
        Assert.Contains("expired", string.Join(" ", result.Problems), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Self_signed_certificate_is_explained_in_plain_language()
    {
        var result = Evaluate(_bundle.SelfSigned, "intranet.example.com", 443, trust: null);
        Assert.Equal(CheckStatus.Error, result.Status);
        Assert.False(result.ChainValid);
        Assert.True(result.HostnameMatch);
        Assert.Contains("self-signed", string.Join(" ", result.Problems), StringComparison.OrdinalIgnoreCase);
        Assert.Contains("trust store", string.Join(" ", result.Problems), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Untrusted_signed_certificate_names_the_missing_root()
    {
        var result = Evaluate(_bundle.Leaf, "www.example.com", 443, trust: null, _bundle.Intermediate);
        Assert.Equal(CheckStatus.Error, result.Status);
        Assert.False(result.ChainValid);
        var text = string.Join(" ", result.Problems);
        Assert.Contains("trust", text, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Expired_intermediate_is_called_out_even_when_the_leaf_is_in_date()
    {
        var trust = new EvaluationTrust
        {
            CustomRoots = new X509Certificate2Collection(_bundle.Root),
            ExtraStore = new X509Certificate2Collection(_bundle.ExpiredIntermediate)
        };
        var result = Evaluate(_bundle.LeafUnderExpiredCa, "apps.example.com", 443, trust, _bundle.ExpiredIntermediate, _bundle.Root);
        Assert.Equal(CheckStatus.Error, result.Status);
        Assert.False(result.ChainValid);
        Assert.Equal(100, result.DaysLeft);
        var text = string.Join(" ", result.Problems);
        Assert.Contains("intermediate", text, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Example Issuing CA 2019", text, StringComparison.Ordinal);
        Assert.Contains("expired", text, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Hostname_mismatch_is_separate_from_a_valid_chain()
    {
        var result = Evaluate(_bundle.Leaf, "api.example.com", 443, _bundle.Trust, _bundle.Intermediate, _bundle.Root);
        Assert.Equal(CheckStatus.Error, result.Status);
        Assert.True(result.ChainValid);
        Assert.False(result.HostnameMatch);
        Assert.Contains("does not match api.example.com", string.Join(" ", result.Problems), StringComparison.Ordinal);
    }

    [Fact]
    public void Not_yet_valid_leaf_is_an_error()
    {
        var result = Evaluate(_bundle.FutureLeaf, "future.example.com", 443, _bundle.Trust, _bundle.Intermediate, _bundle.Root);
        Assert.Equal(CheckStatus.Error, result.Status);
        Assert.Contains("not valid until", string.Join(" ", result.Problems), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Expiring_self_signed_certificate_keeps_the_expiry_status()
    {
        var result = Evaluate(_bundle.ExpiringSelfSigned, "soon.example.com", 443, trust: null);
        Assert.Equal(CheckStatus.Expiring, result.Status);
        Assert.True(result.IsCritical);
        var text = string.Join(" ", result.Problems);
        Assert.Contains("critical window", text, StringComparison.Ordinal);
        Assert.Contains("self-signed", text, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Reclassify_applies_a_new_window_without_another_probe()
    {
        var result = Evaluate(_bundle.WarningLeaf, "warn.example.com", 443, _bundle.Trust, _bundle.Intermediate, _bundle.Root);
        Assert.Equal(CheckStatus.Expiring, result.Status);
        var tighter = new ThresholdSettings { WarnDays = 10, CriticalDays = 3 };
        var again = CertificateEvaluator.Reclassify(result, tighter, _bundle.Now);
        Assert.Equal(CheckStatus.Ok, again.Status);
        Assert.Equal(result.LastChecked, again.LastChecked);
        Assert.Equal(result.Chain[0].Certificate.ThumbprintSha256, again.Chain[0].Certificate.ThumbprintSha256);
    }

    [Fact]
    public void Probe_failure_does_not_invent_certificate_fields()
    {
        var target = new EndpointTarget("down.example", 8443, TlsProbeMode.Direct, "down.example:8443");
        using var capture = ProbeCapture.Failed("Timed out after 20 seconds waiting for a response from down.example:8443.");
        var result = CertificateEvaluator.Evaluate(target, capture, new ThresholdSettings(), _bundle.Now);
        Assert.Equal(CheckStatus.Error, result.Status);
        Assert.False(result.ProbeSucceeded);
        Assert.Null(result.DaysLeft);
        Assert.Null(result.ChainValid);
        Assert.Contains("Timed out", result.Error, StringComparison.Ordinal);
    }

    [Fact]
    public void Pem_and_cer_exports_reload_to_the_same_thumbprint()
    {
        var summary = _bundle.LeafSummary;
        var pem = CertificateFileExporter.ToPem(summary);
        Assert.StartsWith("-----BEGIN CERTIFICATE-----", pem, StringComparison.Ordinal);
        Assert.Contains("-----END CERTIFICATE-----", pem, StringComparison.Ordinal);
        using var fromPem = X509Certificate2.CreateFromPem(pem);
        Assert.Equal(summary.ThumbprintSha1, fromPem.Thumbprint.Replace(" ", "", StringComparison.Ordinal).ToUpperInvariant());

        var cer = CertificateFileExporter.ToCer(summary);
        using var fromCer = new X509Certificate2(cer);
        Assert.Equal(summary.ThumbprintSha256, fromCer.GetCertHashString(System.Security.Cryptography.HashAlgorithmName.SHA256).ToUpperInvariant());
    }

    private EndpointCheckResult Evaluate(
        X509Certificate2 leaf,
        string host,
        int port,
        EvaluationTrust? trust,
        params X509Certificate2[] presented)
    {
        var target = new EndpointTarget(host, port, TlsProbeMode.Direct, $"{host}:{port}");
        using var capture = ProbeCapture.Succeeded(leaf, presented, "TLS 1.3", "TLS_AES_256_GCM_SHA384");
        return CertificateEvaluator.Evaluate(target, capture, new ThresholdSettings(), _bundle.Now, trust);
    }

    public sealed class Bundle : IDisposable
    {
        private readonly List<X509Certificate2> _owned = new();

        public Bundle()
        {
            Now = new DateTimeOffset(2026, 10, 19, 15, 0, 0, TimeSpan.Zero);
            Root = Ca("Example Root CA", Now.AddYears(-5), Now.AddYears(10), null);
            Intermediate = Ca("Example Issuing CA", Now.AddYears(-2), Now.AddYears(2), Root);
            ExpiredIntermediate = Ca("Example Issuing CA 2019", Now.AddYears(-4), Now.AddDays(-15), Root);
            Leaf = LeafCert("www.example.com", new[] { "www.example.com", "example.com" }, Now.AddDays(-30), Now.AddDays(40), Intermediate, false);
            Ecdsa = LeafCert("ecdsa.example.com", new[] { "ecdsa.example.com" }, Now.AddDays(-3), Now.AddDays(80), Intermediate, true);
            CriticalLeaf = LeafCert("critical.example.com", new[] { "critical.example.com" }, Now.AddDays(-20), Now.AddDays(4), Intermediate, false);
            WarningLeaf = LeafCert("warn.example.com", new[] { "warn.example.com" }, Now.AddDays(-20), Now.AddDays(16), Intermediate, false);
            ExpiredLeaf = LeafCert("expired.example.com", new[] { "expired.example.com" }, Now.AddDays(-400), Now.AddDays(-9), Intermediate, false);
            FutureLeaf = LeafCert("future.example.com", new[] { "future.example.com" }, Now.AddDays(3), Now.AddDays(90), Intermediate, false);
            LeafUnderExpiredCa = LeafCert("apps.example.com", new[] { "apps.example.com" }, Now.AddDays(-10), Now.AddDays(100), ExpiredIntermediate, false);
            SelfSigned = CertificateFactory.Create(new CertificateSpec
            {
                CommonName = "intranet.example.com",
                DnsNames = new[] { "intranet.example.com" },
                NotBefore = Now.AddDays(-5),
                NotAfter = Now.AddDays(200)
            });
            _owned.Add(SelfSigned);
            ExpiringSelfSigned = CertificateFactory.Create(new CertificateSpec
            {
                CommonName = "soon.example.com",
                DnsNames = new[] { "soon.example.com" },
                NotBefore = Now.AddDays(-30),
                NotAfter = Now.AddDays(3)
            });
            _owned.Add(ExpiringSelfSigned);
            Trust = new EvaluationTrust { CustomRoots = new X509Certificate2Collection(Root) };
            LeafSummary = CertificateInspector.Summarize(Leaf);
        }

        public DateTimeOffset Now { get; }
        public X509Certificate2 Root { get; }
        public X509Certificate2 Intermediate { get; }
        public X509Certificate2 ExpiredIntermediate { get; }
        public X509Certificate2 Leaf { get; }
        public X509Certificate2 Ecdsa { get; }
        public X509Certificate2 CriticalLeaf { get; }
        public X509Certificate2 WarningLeaf { get; }
        public X509Certificate2 ExpiredLeaf { get; }
        public X509Certificate2 FutureLeaf { get; }
        public X509Certificate2 LeafUnderExpiredCa { get; }
        public X509Certificate2 SelfSigned { get; }
        public X509Certificate2 ExpiringSelfSigned { get; }
        public EvaluationTrust Trust { get; }
        public CertificateSummary LeafSummary { get; }

        public void Dispose()
        {
            foreach (var certificate in _owned)
                certificate.Dispose();
        }

        private X509Certificate2 Ca(string name, DateTimeOffset notBefore, DateTimeOffset notAfter, X509Certificate2? issuer)
        {
            var certificate = CertificateFactory.Create(new CertificateSpec
            {
                CommonName = name,
                Organization = "Example",
                NotBefore = notBefore,
                NotAfter = notAfter,
                IsCertificateAuthority = true,
                ServerAuthentication = false,
                Issuer = issuer
            });
            _owned.Add(certificate);
            return certificate;
        }

        private X509Certificate2 LeafCert(string cn, string[] names, DateTimeOffset notBefore, DateTimeOffset notAfter, X509Certificate2 issuer, bool ecdsa)
        {
            var certificate = CertificateFactory.Create(new CertificateSpec
            {
                CommonName = cn,
                Organization = "Example",
                DnsNames = names,
                NotBefore = notBefore,
                NotAfter = notAfter,
                Issuer = issuer,
                UseEcdsa = ecdsa
            });
            _owned.Add(certificate);
            return certificate;
        }
    }
}
