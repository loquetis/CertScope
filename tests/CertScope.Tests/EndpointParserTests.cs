using CertScope.Core.Models;
using CertScope.Core.Parsing;

namespace CertScope.Tests;

public class EndpointParserTests
{
    [Theory]
    [InlineData("example.com", "example.com", 443, TlsProbeMode.Direct)]
    [InlineData("example.com:8443", "example.com", 8443, TlsProbeMode.Direct)]
    [InlineData("mail.example.com:587", "mail.example.com", 587, TlsProbeMode.SmtpStartTls)]
    [InlineData("mail.example.com:25", "mail.example.com", 25, TlsProbeMode.SmtpStartTls)]
    [InlineData("mail.example.com:465", "mail.example.com", 465, TlsProbeMode.Direct)]
    [InlineData("dc.example.com:636", "dc.example.com", 636, TlsProbeMode.Direct)]
    [InlineData("host.example.com:3389", "host.example.com", 3389, TlsProbeMode.RdpTls)]
    [InlineData("imap.example.com:143", "imap.example.com", 143, TlsProbeMode.ImapStartTls)]
    [InlineData("pop.example.com:110", "pop.example.com", 110, TlsProbeMode.Pop3StartTls)]
    [InlineData("imap.example.com:993", "imap.example.com", 993, TlsProbeMode.Direct)]
    [InlineData("pop.example.com:995", "pop.example.com", 995, TlsProbeMode.Direct)]
    [InlineData("https://example.com/path", "example.com", 443, TlsProbeMode.Direct)]
    [InlineData("https://example.com:8443/admin", "example.com", 8443, TlsProbeMode.Direct)]
    [InlineData("ldaps://dc.example.com", "dc.example.com", 636, TlsProbeMode.Direct)]
    [InlineData("ldaps://dc.example.com:3269", "dc.example.com", 3269, TlsProbeMode.Direct)]
    [InlineData("smtp://mail.example.com", "mail.example.com", 587, TlsProbeMode.SmtpStartTls)]
    [InlineData("smtps://mail.example.com", "mail.example.com", 465, TlsProbeMode.Direct)]
    [InlineData("rdp://rds.example.com", "rds.example.com", 3389, TlsProbeMode.RdpTls)]
    [InlineData("rdp://rds.example.com:3390", "rds.example.com", 3390, TlsProbeMode.RdpTls)]
    [InlineData("imaps://imap.example.com/inbox", "imap.example.com", 993, TlsProbeMode.Direct)]
    [InlineData("pop3s://pop.example.com", "pop.example.com", 995, TlsProbeMode.Direct)]
    [InlineData("imap://imap.example.com", "imap.example.com", 143, TlsProbeMode.ImapStartTls)]
    [InlineData("pop3://pop.example.com", "pop.example.com", 110, TlsProbeMode.Pop3StartTls)]
    [InlineData("https://user:secret@example.com:9443/a", "example.com", 9443, TlsProbeMode.Direct)]
    [InlineData("https://example.com:587/skip", "example.com", 587, TlsProbeMode.Direct)]
    [InlineData("[2001:db8::5]", "2001:db8::5", 443, TlsProbeMode.Direct)]
    [InlineData("[2001:db8::5]:8443", "2001:db8::5", 8443, TlsProbeMode.Direct)]
    [InlineData("https://[2001:db8::5]/health", "2001:db8::5", 443, TlsProbeMode.Direct)]
    [InlineData("ftps://files.example.com", "files.example.com", 990, TlsProbeMode.Direct)]
    public void Parses_hosts_urls_and_ports(string input, string host, int port, TlsProbeMode mode)
    {
        Assert.True(EndpointParser.TryParseEntry(input, out var target, out var error), error);
        Assert.NotNull(target);
        Assert.Equal(host, target!.Host);
        Assert.Equal(port, target.Port);
        Assert.Equal(mode, target.Mode);
        Assert.Equal(input, target.OriginalInput);
    }

    [Fact]
    public void List_skips_comments_blanks_and_csv_header()
    {
        var text = """
            # edge routers
            host,port,mode

            portal.example.com
            mail.example.com,587,smtp
            a.example.com b.example.com
            a.example.com; ldap.example.com:636
            """;
        var parsed = EndpointParser.ParseList(text);
        Assert.Empty(parsed.Errors);
        Assert.Equal(new[]
        {
            "portal.example.com:443",
            "mail.example.com:587",
            "a.example.com:443",
            "b.example.com:443",
            "a.example.com:443",
            "ldap.example.com:636"
        }, parsed.Endpoints.Select(endpoint => endpoint.Endpoint).ToArray());
        Assert.Equal(TlsProbeMode.SmtpStartTls, parsed.Endpoints[1].Mode);
        Assert.Equal(TlsProbeMode.Direct, parsed.Endpoints[5].Mode);
    }

    [Fact]
    public void Csv_mode_overrides_the_port_heuristic()
    {
        var parsed = EndpointParser.ParseList("mail.example.com,443,smtp\nfiles.example.com,443,rdp\n");
        Assert.Empty(parsed.Errors);
        Assert.Equal(TlsProbeMode.SmtpStartTls, parsed.Endpoints[0].Mode);
        Assert.Equal(443, parsed.Endpoints[0].Port);
        Assert.Equal(TlsProbeMode.RdpTls, parsed.Endpoints[1].Mode);
    }

    [Theory]
    [InlineData("example.com:99999", "outside")]
    [InlineData("example.com:0", "outside")]
    [InlineData("ftp://example.com", "scheme")]
    [InlineData(":::bad", "IPv6")]
    [InlineData("example.com,443,nope", "mode")]
    public void Invalid_entries_are_reported(string input, string fragment)
    {
        var parsed = EndpointParser.ParseList(input);
        Assert.Empty(parsed.Endpoints);
        Assert.Contains(parsed.Errors, error => error.Contains(fragment, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Host_and_separate_port_token_are_one_endpoint()
    {
        var parsed = EndpointParser.ParseList("vpn.example.com 8443");
        Assert.Empty(parsed.Errors);
        var endpoint = Assert.Single(parsed.Endpoints);
        Assert.Equal("vpn.example.com", endpoint.Host);
        Assert.Equal(8443, endpoint.Port);
    }

    [Fact]
    public void List_file_round_trips_original_input_and_csv()
    {
        var parsed = EndpointParser.ParseList("https://portal.example.com/app\nmail.example.com:587\n");
        var text = EndpointListFile.Serialize(parsed.Endpoints);
        var again = EndpointListFile.Deserialize(text);
        Assert.Equal(parsed.Endpoints.Select(endpoint => endpoint.OriginalInput), again.Endpoints.Select(endpoint => endpoint.OriginalInput));

        var csv = EndpointListFile.SerializeCsv(parsed.Endpoints);
        var fromCsv = EndpointParser.ParseList(csv);
        Assert.Equal(443, fromCsv.Endpoints[0].Port);
        Assert.Equal(TlsProbeMode.Direct, fromCsv.Endpoints[0].Mode);
        Assert.Equal(587, fromCsv.Endpoints[1].Port);
        Assert.Equal(TlsProbeMode.SmtpStartTls, fromCsv.Endpoints[1].Mode);
    }

    [Fact]
    public void Merge_skips_the_same_host_port_and_mode()
    {
        var existing = EndpointParser.ParseList("a.example.com:443\n").Endpoints;
        var incoming = EndpointParser.ParseList("a.example.com\nb.example.com:587\n").Endpoints;
        var (added, skipped) = EndpointListFile.Merge(existing, incoming);
        Assert.Equal(1, skipped);
        var only = Assert.Single(added);
        Assert.Equal("b.example.com", only.Host);
    }
}
