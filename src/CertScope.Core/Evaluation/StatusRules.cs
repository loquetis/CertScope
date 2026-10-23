using CertScope.Core.Models;

namespace CertScope.Core.Evaluation;

public static class StatusRules
{
    public static int DaysRemaining(DateTimeOffset notAfter, DateTimeOffset now)
        => (int)Math.Floor((notAfter - now).TotalDays);

    public static bool IsExpired(DateTimeOffset notAfter, DateTimeOffset now) => notAfter <= now;

    public static (CheckStatus Status, bool Critical) Classify(DateTimeOffset notAfter, DateTimeOffset now, ThresholdSettings thresholds)
    {
        thresholds.Validate();
        var days = DaysRemaining(notAfter, now);
        if (IsExpired(notAfter, now))
            return (CheckStatus.Expired, true);
        if (days <= thresholds.CriticalDays)
            return (CheckStatus.Expiring, true);
        if (days <= thresholds.WarnDays)
            return (CheckStatus.Expiring, false);
        return (CheckStatus.Ok, false);
    }

    public static string ExpirySentence(
        CheckStatus status,
        bool critical,
        int days,
        DateTimeOffset expires,
        ThresholdSettings thresholds)
    {
        var date = ReportText.Date(expires);
        if (status == CheckStatus.Expired)
        {
            var ago = Math.Max(1, Math.Abs(Math.Min(days, -1)));
            return ago == 1
                ? $"This certificate expired on {date} (1 day ago)."
                : $"This certificate expired on {date} ({ago} days ago).";
        }

        if (status != CheckStatus.Expiring)
            return "";

        var window = critical ? thresholds.CriticalDays : thresholds.WarnDays;
        var windowName = critical ? "critical" : "warning";
        var when = days <= 0 ? "today" : days == 1 ? "in 1 day" : $"in {days} days";
        return $"This certificate expires on {date}, {when}, inside the {windowName} window ({window} days).";
    }

    public static IReadOnlyList<string> ComposeMessages(
        CheckStatus status,
        bool critical,
        int? days,
        DateTimeOffset? expires,
        ThresholdSettings thresholds,
        IReadOnlyList<string> trustProblems)
    {
        var messages = new List<string>();
        if (status is CheckStatus.Expired or CheckStatus.Expiring && days is int dayCount && expires is DateTimeOffset when)
        {
            var sentence = ExpirySentence(status, critical, dayCount, when, thresholds);
            if (sentence.Length > 0)
                messages.Add(sentence);
        }
        else if (status == CheckStatus.Ok && days is int okDays && trustProblems.Count == 0)
        {
            messages.Add($"This certificate is valid and does not expire for {okDays} days, outside the {thresholds.WarnDays}-day warning window.");
        }

        foreach (var problem in trustProblems)
        {
            if (!messages.Contains(problem))
                messages.Add(problem);
        }

        return messages;
    }
}
