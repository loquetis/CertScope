using System.Net;
using System.Security.Cryptography.X509Certificates;
using CertScope.Core.Certificates;
using CertScope.Core.Evaluation;
using CertScope.Core.Models;

namespace CertScope.Tests;

public class StatusAndHostnameTests
{
    private static readonly DateTimeOffset Now = new(2026, 10, 19, 15, 0, 0, TimeSpan.Zero);

    [Theory]
    [InlineData(40, 30, 7, CheckStatus.Ok, false)]
    [InlineData(31, 30, 7, CheckStatus.Ok, false)]
    [InlineData(30, 30, 7, CheckStatus.Expiring, false)]
    [InlineData(8, 30, 7, CheckStatus.Expiring, false)]
    [InlineData(7, 30, 7, CheckStatus.Expiring, true)]
    [InlineData(1, 30, 7, CheckStatus.Expiring, true)]
    [InlineData(0, 30, 0, CheckStatus.Expired, true)]
    public void Classifies_warning_and_critical_windows(int daysAhead, int warn, int critical, CheckStatus status, bool isCritical)
    {
        var thresholds = new ThresholdSettings { WarnDays = warn, CriticalDays = critical };
        var (actual, criticalFlag) = StatusRules.Classify(Now.AddDays(daysAhead), Now, thresholds);
        Assert.Equal(status, actual);
        Assert.Equal(isCritical, criticalFlag);
        Assert.Equal(daysAhead, StatusRules.DaysRemaining(Now.AddDays(daysAhead), Now));
    }

    [Fact]
    public void Hours_inside_the_same_day_are_not_a_full_day()
    {
        Assert.Equal(0, StatusRules.DaysRemaining(Now.AddHours(23), Now));
        Assert.Equal(1, StatusRules.DaysRemaining(Now.AddHours(25), Now));
        Assert.Equal(-1, StatusRules.DaysRemaining(Now.AddHours(-1), Now));
    }

    [Fact]
    public void Exact_expiry_instant_is_expired()
    {
        var (status, critical) = StatusRules.Classify(Now, Now, new ThresholdSettings());
        Assert.Equal(CheckStatus.Expired, status);
        Assert.True(critical);
        Assert.True(StatusRules.IsExpired(Now.AddMinutes(-1), Now));
    }

    [Fact]
    public void Critical_window_cannot_exceed_the_warning_window()
    {
        var thresholds = new ThresholdSettings { WarnDays = 10, CriticalDays = 11 };
        var error = Assert.Throws<ArgumentException>(() => thresholds.Validate());
        Assert.Contains("Critical", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Expiry_sentence_names_the_window()
    {
        var thresholds = new ThresholdSettings();
        var soon = StatusRules.ExpirySentence(CheckStatus.Expiring, true, 4, Now.AddDays(4), thresholds);
        Assert.Contains("critical window (7 days)", soon, StringComparison.Ordinal);
        Assert.Contains("in 4 days", soon, StringComparison.Ordinal);
        var expired = StatusRules.ExpirySentence(CheckStatus.Expired, true, -42, Now.AddDays(-42), thresholds);
        Assert.Contains("42 days ago", expired, StringComparison.Ordinal);
        var today = StatusRules.ExpirySentence(CheckStatus.Expiring, true, 0, Now.AddHours(4), thresholds);
        Assert.Contains("today", today, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("www.example.com", "www.example.com", true)]
    [InlineData("WWW.Example.com.", "*.example.com", true)]
    [InlineData("example.com", "*.example.com", false)]
    [InlineData("a.b.example.com", "*.example.com", false)]
    [InlineData("bücher.example", "xn--bcher-kva.example", true)]
    [InlineData("xn--bcher-kva.example", "bücher.example", true)]
    [InlineData("portal.example.com", "other.example.com", false)]
    [InlineData("", "example.com", false)]
    public void Dns_patterns_follow_wildcard_and_idn_rules(string host, string pattern, bool expected)
    {
        Assert.Equal(expected, HostnameMatcher.DnsNameMatches(host, pattern));
    }

    [Fact]
    public void Certificate_names_prefer_san_over_cn()
    {
        using var certificate = Make(new[] { "www.example.com" }, Array.Empty<IPAddress>(), "cn-only.example.com");
        var match = HostnameMatcher.Evaluate(certificate, "www.example.com");
        Assert.True(match.IsMatch);
        var cnIgnored = HostnameMatcher.Evaluate(certificate, "cn-only.example.com");
        Assert.False(cnIgnored.IsMatch);
        Assert.Contains("www.example.com", cnIgnored.PresentedNames, StringComparison.Ordinal);
    }

    [Fact]
    public void Common_name_is_used_only_when_there_is_no_dns_san()
    {
        using var certificate = Make(Array.Empty<string>(), Array.Empty<IPAddress>(), "legacy.example.com");
        Assert.True(HostnameMatcher.Evaluate(certificate, "legacy.example.com").IsMatch);
        Assert.False(HostnameMatcher.Evaluate(certificate, "other.example.com").IsMatch);
    }

    [Fact]
    public void Ip_address_must_appear_as_an_ip_san()
    {
        using var certificate = Make(new[] { "localhost" }, new[] { IPAddress.Parse("203.0.113.10") }, "localhost");
        Assert.True(HostnameMatcher.Evaluate(certificate, "203.0.113.10").IsMatch);
        Assert.False(HostnameMatcher.Evaluate(certificate, "203.0.113.11").IsMatch);
        Assert.False(HostnameMatcher.Evaluate(certificate, "198.51.100.10").IsMatch);
    }

    [Fact]
    public void Mismatch_text_quotes_the_names_on_the_certificate()
    {
        var text = HostnameMatcher.DescribeMismatch("shop.example", "shop.old.example");
        Assert.Contains("shop.old.example", text, StringComparison.Ordinal);
        Assert.Contains("shop.example", text, StringComparison.Ordinal);
        Assert.Contains("no DNS name", HostnameMatcher.DescribeMismatch("host.example", ""), StringComparison.Ordinal);
    }

    private static X509Certificate2 Make(string[] dns, IPAddress[] ips, string cn)
    {
        return CertificateFactory.Create(new CertificateSpec
        {
            CommonName = cn,
            DnsNames = dns,
            IpAddresses = ips,
            NotBefore = Now.AddDays(-2),
            NotAfter = Now.AddDays(40),
            ServerAuthentication = true
        });
    }
}
