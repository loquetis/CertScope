using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using CertScope.Core.Certificates;
using CertScope.Core.Evaluation;
using CertScope.Core.Models;
using CertScope.Core.Parsing;
using CertScope.Core.Probing;
using CertScope.Core.Store;

namespace CertScope.Core.Demo;

public sealed class DemoSnapshot
{
    public DateTimeOffset AsOf { get; init; }
    public ThresholdSettings Thresholds { get; init; } = new();
    public IReadOnlyList<EndpointTarget> Endpoints { get; init; } = Array.Empty<EndpointTarget>();
    public IReadOnlyList<EndpointCheckResult> Results { get; init; } = Array.Empty<EndpointCheckResult>();
    public IReadOnlyList<StoreCertificateRecord> StoreCertificates { get; init; } = Array.Empty<StoreCertificateRecord>();
    public int SuggestedSelection { get; init; }
}

public static class DemoCatalog
{
    private static readonly JsonSerializerOptions SnapshotJson = new()
    {
        PropertyNameCaseInsensitive = true
    };

    public static DemoSnapshot Create(DateTimeOffset? now = null)
    {
        try
        {
            return CreateWithKeys(now);
        }
        catch (CryptographicException)
        {
            // Windows CNG on Wine cannot import the key blob used while minting a certificate.
            // The packaged snapshot was produced with the same builder and keeps the fictional results.
            return LoadEmbedded();
        }
    }

    public static DemoSnapshot LoadEmbedded()
    {
        const string name = "CertScope.Core.Demo.demo-snapshot.json";
        using var stream = typeof(DemoCatalog).Assembly.GetManifestResourceStream(name)
            ?? throw new InvalidOperationException("The packaged demo snapshot is missing.");
        var snapshot = JsonSerializer.Deserialize<DemoSnapshot>(stream, SnapshotJson);
        if (snapshot is null || snapshot.Results.Count == 0)
            throw new InvalidOperationException("The packaged demo snapshot is empty.");
        return snapshot;
    }

    public static DemoSnapshot CreateWithKeys(DateTimeOffset? now = null)
    {
        var asOf = now ?? DateTimeOffset.UtcNow;
        var thresholds = new ThresholdSettings();
        var owned = new List<X509Certificate2>();
        try
        {
            var root = Own(owned, Ca("Harborline Root CA G2", asOf.AddYears(-10), asOf.AddYears(12), null));
            var issuing = Own(owned, Ca("Harborline Issuing CA", asOf.AddYears(-2), asOf.AddYears(3), root));
            var retired = Own(owned, Ca("Harborline Issuing CA 2019", asOf.AddYears(-6), asOf.AddDays(-20), root));
            var trust = new EvaluationTrust
            {
                CustomRoots = new X509Certificate2Collection(root)
            };
            var retiredTrust = new EvaluationTrust
            {
                CustomRoots = new X509Certificate2Collection(root),
                ExtraStore = new X509Certificate2Collection(retired)
            };

            X509Certificate2 Leaf(string cn, string[] names, DateTimeOffset notBefore, DateTimeOffset notAfter, X509Certificate2 issuer, bool ecdsa = false)
            {
                return Own(owned, CertificateFactory.Create(new CertificateSpec
                {
                    CommonName = cn,
                    Organization = "Harborline",
                    DnsNames = names,
                    NotBefore = notBefore,
                    NotAfter = notAfter,
                    Issuer = issuer,
                    UseEcdsa = ecdsa,
                    ServerAuthentication = true
                }));
            }

            var results = new List<EndpointCheckResult>
            {
                Check("portal.harborline.example", Leaf("portal.harborline.example", new[] { "portal.harborline.example", "www.harborline.example" }, asOf.AddDays(-200), asOf.AddDays(86), issuing), "TLS 1.3", "TLS_AES_256_GCM_SHA384", trust, new[] { issuing, root }, thresholds, asOf),
                Check("mail.harborline.example:587", Leaf("mail.harborline.example", new[] { "mail.harborline.example", "smtp.harborline.example" }, asOf.AddDays(-350), asOf.AddDays(16), issuing), "TLS 1.2", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", trust, new[] { issuing, root }, thresholds, asOf),
                Check("vpn.harborline.example", Leaf("vpn.harborline.example", new[] { "vpn.harborline.example" }, asOf.AddDays(-360), asOf.AddDays(4), issuing, ecdsa: true), "TLS 1.3", "TLS_AES_128_GCM_SHA256", trust, new[] { issuing, root }, thresholds, asOf),
                Check("legacy-app.harborline.example", Leaf("legacy-app.harborline.example", new[] { "legacy-app.harborline.example" }, asOf.AddDays(-400), asOf.AddDays(-42), issuing), "TLS 1.2", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", trust, new[] { issuing, root }, thresholds, asOf),
                Check("ldap.harborline.example:636", Leaf("ldap.harborline.example", new[] { "ldap.harborline.example", "dc1.harborline.example" }, asOf.AddDays(-80), asOf.AddDays(120), issuing), "TLS 1.2", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", trust, new[] { issuing, root }, thresholds, asOf),
                Check("rds.harborline.example:3389", Leaf("rds.harborline.example", new[] { "rds.harborline.example" }, asOf.AddDays(-30), asOf.AddDays(54), issuing), "TLS 1.2", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", trust, new[] { issuing, root }, thresholds, asOf),
                Check("imap.harborline.example:993", Leaf("imap.harborline.example", new[] { "imap.harborline.example" }, asOf.AddDays(-340), asOf.AddDays(22), issuing), "TLS 1.2", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", trust, new[] { issuing, root }, thresholds, asOf),
                Check("intranet.harborline.example", Own(owned, CertificateFactory.Create(new CertificateSpec
                {
                    CommonName = "intranet.harborline.example",
                    Organization = "Harborline",
                    DnsNames = new[] { "intranet.harborline.example" },
                    NotBefore = asOf.AddDays(-10),
                    NotAfter = asOf.AddDays(200),
                    ServerAuthentication = true
                })), "TLS 1.2", "TLS_AES_256_GCM_SHA384", null, Array.Empty<X509Certificate2>(), thresholds, asOf),
                Check("shop.harborline.example", Leaf("shop.old.harborline.example", new[] { "shop.old.harborline.example" }, asOf.AddDays(-20), asOf.AddDays(140), issuing), "TLS 1.3", "TLS_AES_256_GCM_SHA384", trust, new[] { issuing, root }, thresholds, asOf),
                Check("apps.harborline.example", Leaf("apps.harborline.example", new[] { "apps.harborline.example" }, asOf.AddDays(-30), asOf.AddDays(200), retired), "TLS 1.2", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", retiredTrust, new[] { retired, root }, thresholds, asOf),
                CertificateEvaluator.Evaluate(
                    EndpointParser.ParseList("api.partner-link.test:8443").Endpoints[0],
                    ProbeCapture.Failed("Timed out after 20 seconds waiting for a response from api.partner-link.test:8443."),
                    thresholds,
                    asOf)
            };

            var user = Leaf("Alex Morales", new[] { "alex.morales.harborline.example" }, asOf.AddDays(-400), asOf.AddDays(9), issuing);
            var store = new List<StoreCertificateRecord>
            {
                StoreRow("LocalMachine", "WebHosting", results[0], hasKey: true, thresholds, asOf),
                StoreRow("LocalMachine", "My", results[2], hasKey: true, thresholds, asOf),
                StoreRow("LocalMachine", "Remote Desktop", results[5], hasKey: true, thresholds, asOf),
                StoreCertificateMapper.FromSummary(CertificateInspector.Summarize(issuing), "LocalMachine", "CA", false, thresholds, asOf),
                StoreCertificateMapper.FromSummary(CertificateInspector.Summarize(root), "LocalMachine", "Root", false, thresholds, asOf),
                StoreCertificateMapper.FromSummary(CertificateInspector.Summarize(user), "CurrentUser", "My", true, thresholds, asOf),
                StoreRow("LocalMachine", "My", results[3], hasKey: true, thresholds, asOf),
                StoreRow("CurrentUser", "My", results[7], hasKey: false, thresholds, asOf)
            };

            return new DemoSnapshot
            {
                AsOf = asOf,
                Thresholds = thresholds,
                Endpoints = results.Select(result => new EndpointTarget(result.Host, result.Port, result.Mode, result.OriginalInput)).ToArray(),
                Results = results,
                StoreCertificates = store,
                SuggestedSelection = results.ToList().FindIndex(result => result.IsCritical && result.Status == CheckStatus.Expiring)
            };
        }
        finally
        {
            foreach (var certificate in owned)
                certificate.Dispose();
        }
    }

    private static EndpointCheckResult Check(
        string input,
        X509Certificate2 leaf,
        string tls,
        string cipher,
        EvaluationTrust? trust,
        IReadOnlyList<X509Certificate2> presented,
        ThresholdSettings thresholds,
        DateTimeOffset now)
    {
        var target = EndpointParser.ParseList(input).Endpoints[0];
        using var capture = ProbeCapture.Succeeded(leaf, presented, tls, cipher);
        return CertificateEvaluator.Evaluate(target, capture, thresholds, now, trust);
    }

    private static StoreCertificateRecord StoreRow(
        string location,
        string store,
        EndpointCheckResult result,
        bool hasKey,
        ThresholdSettings thresholds,
        DateTimeOffset now)
    {
        var summary = result.Chain.Count > 0 ? result.Chain[0].Certificate : new CertificateSummary();
        return StoreCertificateMapper.FromSummary(
            summary,
            location,
            store,
            hasKey,
            thresholds,
            now,
            result.TrustProblems,
            result.ChainValid ?? true);
    }

    private static X509Certificate2 Ca(string name, DateTimeOffset notBefore, DateTimeOffset notAfter, X509Certificate2? issuer)
        => CertificateFactory.Create(new CertificateSpec
        {
            CommonName = name,
            Organization = "Harborline",
            NotBefore = notBefore,
            NotAfter = notAfter,
            IsCertificateAuthority = true,
            ServerAuthentication = false,
            Issuer = issuer
        });

    private static X509Certificate2 Own(List<X509Certificate2> owned, X509Certificate2 certificate)
    {
        owned.Add(certificate);
        return certificate;
    }
}
