using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;

namespace CertScope.Core.Evaluation;

public readonly record struct HostnameMatchResult(bool IsMatch, string PresentedNames);

public static class HostnameMatcher
{
    public static HostnameMatchResult Evaluate(X509Certificate2 certificate, string host)
    {
        var dns = new List<string>();
        var ips = new List<string>();
        foreach (var extension in certificate.Extensions)
        {
            if (extension is not X509SubjectAlternativeNameExtension san)
                continue;
            dns.AddRange(san.EnumerateDnsNames());
            foreach (var ip in san.EnumerateIPAddresses())
                ips.Add(ip.ToString());
        }

        var presented = dns.Concat(ips).ToArray();
        var presentedText = presented.Length == 0 ? "" : string.Join(", ", presented);
        var candidate = host.Trim();

        if (IPAddress.TryParse(candidate, out var address))
        {
            var match = ips.Any(value => IPAddress.TryParse(value, out var certIp) && certIp.Equals(address));
            return new HostnameMatchResult(match, presentedText);
        }

        if (dns.Count > 0)
            return new HostnameMatchResult(dns.Any(name => DnsNameMatches(candidate, name)), presentedText);

        var cn = certificate.GetNameInfo(X509NameType.SimpleName, false);
        if (string.IsNullOrWhiteSpace(cn))
            return new HostnameMatchResult(false, presentedText);

        var cnMatch = DnsNameMatches(candidate, cn);
        var shown = presentedText.Length == 0 ? cn : presentedText;
        return new HostnameMatchResult(cnMatch, shown);
    }

    public static string DescribeMismatch(string host, string presentedNames)
    {
        if (string.IsNullOrWhiteSpace(presentedNames))
            return $"The certificate has no DNS name or IP address for {host}.";
        return $"The name on the certificate ({presentedNames}) does not match {host}.";
    }

    public static bool DnsNameMatches(string host, string pattern)
    {
        host = Canon(host);
        pattern = Canon(pattern);
        if (host.Length == 0 || pattern.Length == 0)
            return false;

        if (pattern.StartsWith("*.", StringComparison.Ordinal))
        {
            var suffix = pattern[1..];
            if (!host.EndsWith(suffix, StringComparison.Ordinal))
                return false;
            var prefix = host[..^suffix.Length];
            return prefix.Length > 0 && !prefix.Contains('.') && prefix != "*";
        }

        return host == pattern;
    }

    private static string Canon(string value)
    {
        value = value.Trim().TrimEnd('.').ToLowerInvariant();
        if (value.Length == 0)
            return value;
        if (IPAddress.TryParse(value, out var ip))
            return ip.AddressFamily == AddressFamily.InterNetworkV6 ? ip.ToString() : value;
        try
        {
            return new IdnMapping().GetAscii(value);
        }
        catch (ArgumentException)
        {
            return value;
        }
    }
}
