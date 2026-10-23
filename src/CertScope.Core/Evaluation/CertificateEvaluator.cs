using CertScope.Core.Models;
using CertScope.Core.Probing;

namespace CertScope.Core.Evaluation;

public static class CertificateEvaluator
{
    public static EndpointCheckResult Evaluate(
        EndpointTarget target,
        ProbeCapture probe,
        ThresholdSettings thresholds,
        DateTimeOffset now,
        EvaluationTrust? trust = null)
    {
        thresholds.Validate();
        if (!probe.Success || probe.Leaf is null)
        {
            var reason = string.IsNullOrWhiteSpace(probe.FailureReason)
                ? $"Could not check {target.Host}:{target.Port}."
                : probe.FailureReason!;
            return EndpointCheckResult.Failed(target, reason, now);
        }

        var summary = CertificateInspector.Summarize(probe.Leaf);
        var assessment = ChainAssessor.Assess(probe.Leaf, probe.Presented, now, trust);
        var hostname = HostnameMatcher.Evaluate(probe.Leaf, target.Host);
        var trustProblems = new List<string>(assessment.Problems);
        if (!hostname.IsMatch)
            trustProblems.Add(HostnameMatcher.DescribeMismatch(target.Host, hostname.PresentedNames));

        var (status, critical) = StatusRules.Classify(summary.NotAfter, now, thresholds);
        if (status == CheckStatus.Ok && (summary.NotBefore > now || !assessment.ChainValid || !hostname.IsMatch))
        {
            status = CheckStatus.Error;
            critical = false;
        }

        var days = StatusRules.DaysRemaining(summary.NotAfter, now);
        var problems = StatusRules.ComposeMessages(status, critical, days, summary.NotAfter, thresholds, trustProblems);

        return new EndpointCheckResult
        {
            Host = target.Host,
            Port = target.Port,
            OriginalInput = target.OriginalInput,
            Mode = target.Mode,
            Status = status,
            IsCritical = critical,
            DaysLeft = days,
            Expires = summary.NotAfter,
            NotBefore = summary.NotBefore,
            SubjectCn = summary.SubjectCn,
            Subject = summary.Subject,
            Sans = string.Join(", ", summary.Names),
            Issuer = summary.IssuerCn,
            Key = summary.KeyDescription,
            SignatureAlgorithm = summary.SignatureAlgorithm,
            TlsVersion = probe.TlsVersion ?? "",
            CipherSuite = probe.CipherSuite ?? "",
            ChainValid = assessment.ChainValid,
            HostnameMatch = hostname.IsMatch,
            LastChecked = now,
            Error = status == CheckStatus.Error ? string.Join(" ", trustProblems) : "",
            TrustProblems = trustProblems,
            Problems = problems,
            Chain = assessment.Links,
            ProbeSucceeded = true
        };
    }

    public static EndpointCheckResult Reclassify(EndpointCheckResult prior, ThresholdSettings thresholds, DateTimeOffset now)
    {
        thresholds.Validate();
        if (!prior.ProbeSucceeded || prior.Expires is null)
            return prior;

        var (status, critical) = StatusRules.Classify(prior.Expires.Value, now, thresholds);
        if (status == CheckStatus.Ok && (prior.NotBefore > now || prior.ChainValid == false || prior.HostnameMatch == false))
        {
            status = CheckStatus.Error;
            critical = false;
        }

        var days = StatusRules.DaysRemaining(prior.Expires.Value, now);
        return new EndpointCheckResult
        {
            Host = prior.Host,
            Port = prior.Port,
            OriginalInput = prior.OriginalInput,
            Mode = prior.Mode,
            Status = status,
            IsCritical = critical,
            DaysLeft = days,
            Expires = prior.Expires,
            NotBefore = prior.NotBefore,
            SubjectCn = prior.SubjectCn,
            Subject = prior.Subject,
            Sans = prior.Sans,
            Issuer = prior.Issuer,
            Key = prior.Key,
            SignatureAlgorithm = prior.SignatureAlgorithm,
            TlsVersion = prior.TlsVersion,
            CipherSuite = prior.CipherSuite,
            ChainValid = prior.ChainValid,
            HostnameMatch = prior.HostnameMatch,
            LastChecked = prior.LastChecked,
            Error = status == CheckStatus.Error ? string.Join(" ", prior.TrustProblems) : "",
            TrustProblems = prior.TrustProblems,
            Problems = StatusRules.ComposeMessages(status, critical, days, prior.Expires, thresholds, prior.TrustProblems),
            Chain = prior.Chain,
            ProbeSucceeded = true
        };
    }
}
