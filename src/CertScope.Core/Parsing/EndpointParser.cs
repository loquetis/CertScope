using System.Globalization;
using System.Net;
using System.Net.Sockets;
using CertScope.Core.Models;

namespace CertScope.Core.Parsing;

public static class EndpointParser
{
    public static EndpointParseResult ParseList(string? text)
    {
        var endpoints = new List<EndpointTarget>();
        var errors = new List<string>();
        if (string.IsNullOrWhiteSpace(text))
            return new EndpointParseResult(endpoints, errors);

        var lines = text.Replace("\r\n", "\n").Replace('\r', '\n').Split('\n');
        var dataLine = 0;
        for (var i = 0; i < lines.Length; i++)
        {
            var raw = lines[i].Trim();
            if (raw.Length == 0 || raw.StartsWith('#'))
                continue;

            dataLine++;
            if (dataLine == 1 && IsHeader(raw))
                continue;

            var pieces = SplitPieces(raw);
            foreach (var piece in pieces)
            {
                if (TryParseEntry(piece, out var target, out var error))
                    endpoints.Add(target!);
                else
                    errors.Add($"Line {i + 1}: {error}");
            }
        }

        return new EndpointParseResult(endpoints, errors);
    }

    public static bool TryParseEntry(string text, out EndpointTarget? target, out string error)
    {
        target = null;
        error = "";
        var token = text.Trim().Trim('"');
        if (token.Length == 0)
        {
            error = "The entry is empty.";
            return false;
        }

        if (token.Contains("://", StringComparison.Ordinal))
            return TryParseUri(token, out target, out error);

        if (!token.Contains("://", StringComparison.Ordinal) && token.Contains(','))
            return TryParseCsv(token, out target, out error);

        if (token.StartsWith('['))
            return TryParseBracketHost(token, null, null, token, out target, out error);

        if (IPAddress.TryParse(token, out var ip) && ip.AddressFamily == AddressFamily.InterNetworkV6)
            return Create(ip.ToString(), DefaultPort(null), null, token, out target, out error);

        var colon = token.LastIndexOf(':');
        if (colon > 0 && colon < token.Length - 1 && token.IndexOf(':') == colon)
        {
            var host = token[..colon].Trim();
            var portText = token[(colon + 1)..].Trim();
            if (int.TryParse(portText, NumberStyles.None, CultureInfo.InvariantCulture, out _))
                return Create(host, ParsePort(portText), null, token, out target, out error);
        }

        return Create(token, DefaultPort(null), null, token, out target, out error);
    }

    private static bool TryParseCsv(string token, out EndpointTarget? target, out string error)
    {
        target = null;
        error = "";
        var parts = token.Split(',');
        if (parts.Length >= 2 && int.TryParse(parts[1].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out _))
        {
            var host = parts[0].Trim();
            var port = ParsePort(parts[1].Trim());
            string? mode = parts.Length >= 3 ? parts[2].Trim() : null;
            return Create(host, port, mode, token, out target, out error);
        }

        error = "The comma-separated entry is not host,port.";
        return false;
    }

    private static bool TryParseUri(string token, out EndpointTarget? target, out string error)
    {
        target = null;
        error = "";
        if (!Uri.TryCreate(token, UriKind.Absolute, out var uri) || string.IsNullOrWhiteSpace(uri.Host))
        {
            error = $"\"{token}\" is not a valid URL.";
            return false;
        }

        var scheme = uri.Scheme.ToLowerInvariant();
        if (!KnownSchemes.Contains(scheme))
        {
            error = $"The URL scheme \"{uri.Scheme}\" is not supported.";
            return false;
        }

        var port = uri.IsDefaultPort ? DefaultPort(scheme) : uri.Port;
        var host = uri.IdnHost;
        if (uri.HostNameType == UriHostNameType.IPv6)
            host = uri.Host.Trim('[', ']');

        return Create(host, port, SchemeMode(scheme), token, out target, out error);
    }

    private static bool TryParseBracketHost(string token, string? mode, int? explicitPort, string original, out EndpointTarget? target, out string error)
    {
        target = null;
        error = "";
        var end = token.IndexOf(']');
        if (end <= 1)
        {
            error = $"\"{token}\" is not a valid IPv6 address.";
            return false;
        }

        var host = token[1..end];
        if (!IPAddress.TryParse(host, out _))
        {
            error = $"\"{host}\" is not a valid IPv6 address.";
            return false;
        }

        var port = explicitPort ?? DefaultPort(null);
        if (end < token.Length - 1)
        {
            var rest = token[(end + 1)..];
            if (!rest.StartsWith(':') || !int.TryParse(rest[1..], NumberStyles.None, CultureInfo.InvariantCulture, out _))
            {
                error = $"\"{token}\" is not a valid [IPv6]:port address.";
                return false;
            }

            port = ParsePort(rest[1..]);
        }

        return Create(host, port, mode, original, out target, out error);
    }

    private static bool Create(string host, int port, string? modeText, string original, out EndpointTarget? target, out string error)
    {
        target = null;
        error = "";
        host = host.Trim().TrimEnd('.');
        if (host.Length == 0)
        {
            error = "The host name is empty.";
            return false;
        }

        if (host.Contains(' ') || host.Contains('/') || host.Contains('\\'))
        {
            error = $"\"{host}\" is not a valid host name.";
            return false;
        }

        if (port is < 1 or > 65535)
        {
            error = $"Port {port} is outside 1–65535.";
            return false;
        }

        if (IPAddress.TryParse(host, out var address))
        {
            if (address.AddressFamily == AddressFamily.InterNetworkV6)
                host = address.ToString();
        }
        else
        {
            if (host.Contains(':'))
            {
                error = $"\"{host}\" is not a valid IPv6 address.";
                return false;
            }

            try
            {
                _ = new IdnMapping().GetAscii(host);
            }
            catch (ArgumentException)
            {
                error = $"\"{host}\" is not a valid host name.";
                return false;
            }
        }

        TlsProbeMode mode;
        if (!string.IsNullOrWhiteSpace(modeText))
        {
            if (!TryMode(modeText, out mode))
            {
                error = $"\"{modeText}\" is not a known TLS mode.";
                return false;
            }
        }
        else
        {
            mode = ModeForPort(port);
        }

        target = new EndpointTarget(host, port, mode, original.Trim());
        return true;
    }

    private static int ParsePort(string text)
    {
        if (!int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var port))
            return -1;
        return port;
    }

    private static bool IsHeader(string line)
    {
        var cell = line.Split(',')[0].Trim().Trim('"');
        return cell.Equals("host", StringComparison.OrdinalIgnoreCase)
            || cell.Equals("hostname", StringComparison.OrdinalIgnoreCase)
            || cell.Equals("endpoint", StringComparison.OrdinalIgnoreCase)
            || cell.Equals("url", StringComparison.OrdinalIgnoreCase);
    }

    private static List<string> SplitPieces(string raw)
    {
        if (raw.Contains("://", StringComparison.Ordinal))
            return new List<string> { raw };

        if (raw.Contains(';'))
        {
            return raw.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .SelectMany(SplitWhitespaceHosts)
                .ToList();
        }

        if (raw.Contains(',') && !LooksLikeCsvRow(raw))
        {
            return raw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .ToList();
        }

        return SplitWhitespaceHosts(raw).ToList();
    }

    private static bool LooksLikeCsvRow(string raw)
    {
        var parts = raw.Split(',');
        return parts.Length >= 2 && int.TryParse(parts[1].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out _);
    }

    private static IEnumerable<string> SplitWhitespaceHosts(string raw)
    {
        var parts = raw.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (parts.Length <= 1)
        {
            yield return raw.Trim();
            yield break;
        }

        // "host 443" is a host and a port, not two endpoints.
        if (parts.Length == 2 && int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out _))
        {
            yield return parts[0] + ":" + parts[1];
            yield break;
        }

        foreach (var part in parts)
            yield return part;
    }

    public static int DefaultPort(string? scheme) => scheme?.ToLowerInvariant() switch
    {
        "https" => 443,
        "ldaps" => 636,
        "smtp" or "submission" => 587,
        "smtps" => 465,
        "imap" => 143,
        "imaps" => 993,
        "pop3" => 110,
        "pop3s" => 995,
        "rdp" => 3389,
        "ftps" => 990,
        _ => 443
    };

    private static string? SchemeMode(string scheme) => scheme switch
    {
        "smtp" or "submission" => "smtp",
        "imap" => "imap",
        "pop3" => "pop3",
        "rdp" => "rdp",
        _ => "tls"
    };

    public static TlsProbeMode ModeForPort(int port) => port switch
    {
        25 or 587 => TlsProbeMode.SmtpStartTls,
        143 => TlsProbeMode.ImapStartTls,
        110 => TlsProbeMode.Pop3StartTls,
        3389 => TlsProbeMode.RdpTls,
        _ => TlsProbeMode.Direct
    };

    public static bool TryMode(string text, out TlsProbeMode mode)
    {
        switch (text.Trim().ToLowerInvariant())
        {
            case "tls":
            case "ssl":
            case "direct":
            case "https":
            case "ldaps":
            case "smtps":
            case "imaps":
            case "pop3s":
            case "ftps":
                mode = TlsProbeMode.Direct;
                return true;
            case "smtp":
            case "starttls":
            case "submission":
                mode = TlsProbeMode.SmtpStartTls;
                return true;
            case "imap":
                mode = TlsProbeMode.ImapStartTls;
                return true;
            case "pop3":
            case "stls":
                mode = TlsProbeMode.Pop3StartTls;
                return true;
            case "rdp":
                mode = TlsProbeMode.RdpTls;
                return true;
            default:
                mode = TlsProbeMode.Direct;
                return false;
        }
    }

    public static string ModeToken(TlsProbeMode mode) => mode switch
    {
        TlsProbeMode.SmtpStartTls => "smtp",
        TlsProbeMode.ImapStartTls => "imap",
        TlsProbeMode.Pop3StartTls => "pop3",
        TlsProbeMode.RdpTls => "rdp",
        _ => "tls"
    };

    private static readonly HashSet<string> KnownSchemes = new(StringComparer.OrdinalIgnoreCase)
    {
        "https", "ldaps", "smtp", "submission", "smtps", "imap", "imaps", "pop3", "pop3s", "rdp", "ftps"
    };
}
