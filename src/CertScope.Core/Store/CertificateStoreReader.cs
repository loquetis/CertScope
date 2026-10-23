using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using CertScope.Core.Evaluation;
using CertScope.Core.Models;

namespace CertScope.Core.Store;

public static class CertificateStoreReader
{
    public static readonly IReadOnlyList<(string Location, StoreLocation Scope, string Name)> WindowsStores =
        new (string, StoreLocation, string)[]
        {
            ("CurrentUser", StoreLocation.CurrentUser, "My"),
            ("CurrentUser", StoreLocation.CurrentUser, "Root"),
            ("CurrentUser", StoreLocation.CurrentUser, "CA"),
            ("CurrentUser", StoreLocation.CurrentUser, "WebHosting"),
            ("LocalMachine", StoreLocation.LocalMachine, "My"),
            ("LocalMachine", StoreLocation.LocalMachine, "Root"),
            ("LocalMachine", StoreLocation.LocalMachine, "CA"),
            ("LocalMachine", StoreLocation.LocalMachine, "WebHosting"),
            ("LocalMachine", StoreLocation.LocalMachine, "Remote Desktop")
        };

    public static StoreReadResult Read(ThresholdSettings thresholds, DateTimeOffset now)
    {
        var records = new List<StoreCertificateRecord>();
        var errors = new List<string>();
        foreach (var store in WindowsStores)
        {
            try
            {
                using var opened = new X509Store(store.Name, store.Scope);
                opened.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
                foreach (var certificate in opened.Certificates)
                {
                    try
                    {
                        var hasKey = false;
                        try
                        {
                            hasKey = certificate.HasPrivateKey;
                        }
                        catch (CryptographicException)
                        {
                            hasKey = false;
                        }

                        records.Add(StoreCertificateMapper.FromCertificate(
                            certificate,
                            store.Location,
                            store.Name,
                            hasKey,
                            thresholds,
                            now));
                    }
                    catch (Exception ex)
                    {
                        errors.Add($"{store.Location}\\{store.Name}: {ex.Message}");
                    }
                    finally
                    {
                        certificate.Dispose();
                    }
                }
            }
            catch (Exception ex) when (IsMissingStore(ex))
            {
            }
            catch (Exception ex)
            {
                errors.Add($"{store.Location}\\{store.Name}: {ex.Message}");
            }
        }

        return new StoreReadResult(records, errors);
    }

    private static bool IsMissingStore(Exception exception)
    {
        if (exception.HResult == unchecked((int)0x80070002))
            return true;
        var message = exception.Message ?? "";
        return message.Contains("cannot find", StringComparison.OrdinalIgnoreCase)
            || message.Contains("does not exist", StringComparison.OrdinalIgnoreCase);
    }
}

public static class StoreCertificateMapper
{
    public static StoreCertificateRecord FromCertificate(
        X509Certificate2 certificate,
        string location,
        string storeName,
        bool hasPrivateKey,
        ThresholdSettings thresholds,
        DateTimeOffset now,
        EvaluationTrust? trust = null)
    {
        var summary = CertificateInspector.Summarize(certificate);
        var assessment = ChainAssessor.Assess(certificate, Array.Empty<X509Certificate2>(), now, trust);
        return Build(summary, assessment.Problems, location, storeName, hasPrivateKey, thresholds, now, assessment.ChainValid);
    }

    public static StoreCertificateRecord FromSummary(
        CertificateSummary summary,
        string location,
        string storeName,
        bool hasPrivateKey,
        ThresholdSettings thresholds,
        DateTimeOffset now,
        IReadOnlyList<string>? trustProblems = null,
        bool? chainValid = null)
    {
        return Build(summary, trustProblems ?? Array.Empty<string>(), location, storeName, hasPrivateKey, thresholds, now, chainValid ?? true);
    }

    public static StoreCertificateRecord Reclassify(StoreCertificateRecord prior, ThresholdSettings thresholds, DateTimeOffset now)
    {
        var (status, critical) = Classify(prior.Expires, prior.NotBefore, prior.TrustProblems.Count > 0, now, thresholds);
        var days = StatusRules.DaysRemaining(prior.Expires, now);
        return new StoreCertificateRecord
        {
            Location = prior.Location,
            StoreName = prior.StoreName,
            SubjectCn = prior.SubjectCn,
            Subject = prior.Subject,
            Issuer = prior.Issuer,
            NotBefore = prior.NotBefore,
            Expires = prior.Expires,
            DaysLeft = days,
            Status = status,
            IsCritical = critical,
            ThumbprintSha1 = prior.ThumbprintSha1,
            ThumbprintSha256 = prior.ThumbprintSha256,
            Key = prior.Key,
            SignatureAlgorithm = prior.SignatureAlgorithm,
            HasPrivateKey = prior.HasPrivateKey,
            Certificate = prior.Certificate,
            TrustProblems = prior.TrustProblems,
            Problems = StatusRules.ComposeMessages(status, critical, days, prior.Expires, thresholds, prior.TrustProblems)
        };
    }

    private static StoreCertificateRecord Build(
        CertificateSummary summary,
        IReadOnlyList<string> trustProblems,
        string location,
        string storeName,
        bool hasPrivateKey,
        ThresholdSettings thresholds,
        DateTimeOffset now,
        bool chainValid)
    {
        var (status, critical) = Classify(summary.NotAfter, summary.NotBefore, !chainValid || trustProblems.Count > 0, now, thresholds);
        var days = StatusRules.DaysRemaining(summary.NotAfter, now);
        var messages = StatusRules.ComposeMessages(status, critical, days, summary.NotAfter, thresholds, trustProblems);
        return new StoreCertificateRecord
        {
            Location = location,
            StoreName = storeName,
            SubjectCn = summary.SubjectCn,
            Subject = summary.Subject,
            Issuer = summary.IssuerCn,
            NotBefore = summary.NotBefore,
            Expires = summary.NotAfter,
            DaysLeft = days,
            Status = status,
            IsCritical = critical,
            ThumbprintSha1 = summary.ThumbprintSha1,
            ThumbprintSha256 = summary.ThumbprintSha256,
            Key = summary.KeyDescription,
            SignatureAlgorithm = summary.SignatureAlgorithm,
            HasPrivateKey = hasPrivateKey,
            Certificate = summary,
            TrustProblems = trustProblems,
            Problems = messages
        };
    }

    private static (CheckStatus Status, bool Critical) Classify(
        DateTimeOffset notAfter,
        DateTimeOffset notBefore,
        bool trustIssue,
        DateTimeOffset now,
        ThresholdSettings thresholds)
    {
        var (status, critical) = StatusRules.Classify(notAfter, now, thresholds);
        if (status == CheckStatus.Ok && (notBefore > now || trustIssue))
            return (CheckStatus.Error, false);
        return (status, critical);
    }
}
