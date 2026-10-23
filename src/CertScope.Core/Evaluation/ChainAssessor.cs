using System.Security.Cryptography.X509Certificates;
using CertScope.Core.Models;

namespace CertScope.Core.Evaluation;

public sealed class ChainAssessment
{
    public bool ChainValid { get; init; }
    public IReadOnlyList<string> Problems { get; init; } = Array.Empty<string>();
    public IReadOnlyList<ChainLink> Links { get; init; } = Array.Empty<ChainLink>();
}

public static class ChainAssessor
{
    public static ChainAssessment Assess(
        X509Certificate2 leaf,
        IReadOnlyList<X509Certificate2> presented,
        DateTimeOffset now,
        EvaluationTrust? trust)
    {
        var problems = new List<string>();
        var links = new List<ChainLink>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var flags = X509ChainStatusFlags.NoError;
        var leafNotYetValid = CertTime.Read(leaf.NotBefore) > now;
        var leafSelfSigned = CertificateInspector.IsSelfSigned(leaf);

        try
        {
            using var chain = new X509Chain();
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.DisableCertificateDownloads = true;
            chain.ChainPolicy.VerificationTime = DateTime.SpecifyKind(now.ToLocalTime().DateTime, DateTimeKind.Local);
            if (trust?.CustomRoots is { Count: > 0 } roots)
            {
                chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                chain.ChainPolicy.CustomTrustStore.AddRange(roots);
            }

            if (trust?.ExtraStore is { Count: > 0 } extra)
                chain.ChainPolicy.ExtraStore.AddRange(extra);
            foreach (var certificate in presented)
                chain.ChainPolicy.ExtraStore.Add(certificate);

            chain.Build(leaf);
            for (var i = 0; i < chain.ChainElements.Count; i++)
            {
                var element = chain.ChainElements[i];
                var summary = CertificateInspector.Summarize(element.Certificate);
                seen.Add(summary.ThumbprintSha1);
                var notes = new List<string>();
                var isLeaf = i == 0;
                foreach (var status in element.ChainElementStatus)
                {
                    if (status.Status is X509ChainStatusFlags.NoError
                        or X509ChainStatusFlags.OfflineRevocation
                        or X509ChainStatusFlags.RevocationStatusUnknown)
                        continue;

                    flags |= status.Status;
                    if (status.Status == X509ChainStatusFlags.NotTimeValid && isLeaf)
                    {
                        notes.Add(leafNotYetValid
                            ? $"Not valid until {ReportText.Date(summary.NotBefore)}."
                            : $"Expired on {ReportText.Date(summary.NotAfter)}.");
                        continue;
                    }

                    var sentence = ExplainFlag(status.Status, element.Certificate, isLeaf, now);
                    if (sentence.Length > 0)
                        notes.Add(sentence);
                }

                if (summary.NotAfter <= now && !isLeaf)
                    notes.Add($"Expired on {ReportText.Date(summary.NotAfter)}.");
                else if (summary.NotBefore > now && !isLeaf)
                    notes.Add($"Not valid until {ReportText.Date(summary.NotBefore)}.");

                links.Add(new ChainLink { Certificate = summary, Notes = notes });
            }
        }
        catch (Exception ex)
        {
            problems.Add($"The certificate chain could not be built. {ex.Message}");
            flags |= X509ChainStatusFlags.PartialChain;
        }

        foreach (var certificate in presented)
        {
            var summary = CertificateInspector.Summarize(certificate);
            if (!seen.Add(summary.ThumbprintSha1))
                continue;
            var notes = new List<string>();
            if (summary.NotAfter <= now)
                notes.Add($"Expired on {ReportText.Date(summary.NotAfter)}.");
            if (summary.NotBefore > now)
                notes.Add($"Not valid until {ReportText.Date(summary.NotBefore)}.");
            links.Add(new ChainLink { Certificate = summary, Notes = notes });
        }

        if (links.Count == 0 || !seen.Contains(CertificateInspector.NormalizeHex(leaf.Thumbprint)))
            links.Insert(0, new ChainLink { Certificate = CertificateInspector.Summarize(leaf) });

        AddStructuralProblems(problems, flags, leafSelfSigned, links, now, leafNotYetValid);
        return new ChainAssessment
        {
            ChainValid = IsChainValid(flags, links, now),
            Problems = problems,
            Links = links
        };
    }

    private static bool IsChainValid(X509ChainStatusFlags flags, IReadOnlyList<ChainLink> links, DateTimeOffset now)
    {
        var meaningful = flags & ~(X509ChainStatusFlags.NotTimeValid
            | X509ChainStatusFlags.OfflineRevocation
            | X509ChainStatusFlags.RevocationStatusUnknown);
        if (meaningful != X509ChainStatusFlags.NoError)
            return false;

        for (var i = 1; i < links.Count; i++)
        {
            var certificate = links[i].Certificate;
            if (certificate.NotAfter <= now || certificate.NotBefore > now)
                return false;
        }

        return true;
    }

    private static void AddStructuralProblems(
        List<string> problems,
        X509ChainStatusFlags flags,
        bool leafSelfSigned,
        IReadOnlyList<ChainLink> links,
        DateTimeOffset now,
        bool leafNotYetValid)
    {
        var untrusted = flags.HasFlag(X509ChainStatusFlags.UntrustedRoot) || flags.HasFlag(X509ChainStatusFlags.ExplicitDistrust);
        var partial = flags.HasFlag(X509ChainStatusFlags.PartialChain);

        if (leafSelfSigned && (untrusted || partial || links.Count == 1))
            problems.Add("This certificate is self-signed. Nothing in the trust store vouches for it.");
        else if (flags.HasFlag(X509ChainStatusFlags.ExplicitDistrust))
            problems.Add("A certificate in the chain is explicitly distrusted.");
        else if (untrusted && partial)
            problems.Add("The server did not present a complete chain, and the root is not in this computer's trust store.");
        else if (untrusted)
            problems.Add("The chain ends at a root this computer does not trust.");
        else if (partial)
            problems.Add("The server did not present a complete chain, and the missing issuer is not in the trust store.");

        if (flags.HasFlag(X509ChainStatusFlags.NotSignatureValid))
            problems.Add("A signature in the chain does not verify.");
        if (flags.HasFlag(X509ChainStatusFlags.Revoked))
            problems.Add("A certificate in the chain has been revoked.");
        if (flags.HasFlag(X509ChainStatusFlags.HasWeakSignature))
            problems.Add("A certificate in the chain uses a weak signature.");
        if (flags.HasFlag(X509ChainStatusFlags.Cyclic))
            problems.Add("The chain loops back on itself.");
        if (flags.HasFlag(X509ChainStatusFlags.NotValidForUsage) || flags.HasFlag(X509ChainStatusFlags.InvalidBasicConstraints))
            problems.Add("A certificate is not allowed to sign the one below it.");

        if (leafNotYetValid)
            problems.Add($"This certificate is not valid until {ReportText.Date(links[0].Certificate.NotBefore)}.");

        for (var i = 1; i < links.Count; i++)
        {
            var certificate = links[i].Certificate;
            var role = certificate.SelfSigned ? "root" : "intermediate";
            if (certificate.NotAfter <= now)
            {
                problems.Add($"The {role} certificate \"{certificate.SubjectCn}\" expired on {ReportText.Date(certificate.NotAfter)}, so clients will reject the chain even if the leaf is still in date.");
            }
            else if (certificate.NotBefore > now)
            {
                problems.Add($"The {role} certificate \"{certificate.SubjectCn}\" is not valid until {ReportText.Date(certificate.NotBefore)}.");
            }
        }
    }

    private static string ExplainFlag(X509ChainStatusFlags flag, X509Certificate2 certificate, bool isLeaf, DateTimeOffset now)
    {
        var cn = CertificateInspector.CommonName(certificate, issuer: false);
        if (flag.HasFlag(X509ChainStatusFlags.NotTimeValid))
        {
            var notAfter = CertTime.Read(certificate.NotAfter);
            var notBefore = CertTime.Read(certificate.NotBefore);
            if (notAfter <= now)
            {
                return isLeaf
                    ? $"Expired on {ReportText.Date(notAfter)}."
                    : $"The issuer \"{cn}\" expired on {ReportText.Date(notAfter)}.";
            }

            return isLeaf
                ? $"Not valid until {ReportText.Date(notBefore)}."
                : $"The issuer \"{cn}\" is not valid until {ReportText.Date(notBefore)}.";
        }

        if (flag.HasFlag(X509ChainStatusFlags.NotSignatureValid))
            return "The signature does not verify.";
        if (flag.HasFlag(X509ChainStatusFlags.Revoked))
            return "This certificate has been revoked.";
        if (flag.HasFlag(X509ChainStatusFlags.UntrustedRoot))
            return "This root is not in the trust store.";
        if (flag.HasFlag(X509ChainStatusFlags.PartialChain))
            return "The issuer is missing.";
        if (flag.HasFlag(X509ChainStatusFlags.HasWeakSignature))
            return "The signature is weak.";
        return "";
    }
}
