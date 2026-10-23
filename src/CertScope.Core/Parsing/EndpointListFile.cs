using System.Text;
using CertScope.Core.Models;

namespace CertScope.Core.Parsing;

public static class EndpointListFile
{
    public static string Serialize(IReadOnlyList<EndpointTarget> endpoints)
    {
        var sb = new StringBuilder();
        sb.AppendLine("# CertScope endpoint list");
        sb.AppendLine("# One host, host:port, or URL per line. Lines starting with # are ignored.");
        foreach (var endpoint in endpoints)
        {
            var line = string.IsNullOrWhiteSpace(endpoint.OriginalInput)
                ? $"{endpoint.Host}:{endpoint.Port}"
                : endpoint.OriginalInput;
            sb.AppendLine(line);
        }

        return sb.ToString();
    }

    public static string SerializeCsv(IReadOnlyList<EndpointTarget> endpoints)
    {
        var sb = new StringBuilder();
        sb.AppendLine("host,port,mode");
        foreach (var endpoint in endpoints)
        {
            sb.Append(Csv(endpoint.Host));
            sb.Append(',');
            sb.Append(endpoint.Port.ToString(System.Globalization.CultureInfo.InvariantCulture));
            sb.Append(',');
            sb.AppendLine(EndpointParser.ModeToken(endpoint.Mode));
        }

        return sb.ToString();
    }

    public static EndpointParseResult Deserialize(string? text) => EndpointParser.ParseList(text);

    public static (IReadOnlyList<EndpointTarget> Added, int Skipped) Merge(
        IReadOnlyList<EndpointTarget> existing,
        IEnumerable<EndpointTarget> incoming)
    {
        var seen = new HashSet<string>(existing.Select(Key), StringComparer.OrdinalIgnoreCase);
        var added = new List<EndpointTarget>();
        var skipped = 0;
        foreach (var endpoint in incoming)
        {
            if (!seen.Add(Key(endpoint)))
            {
                skipped++;
                continue;
            }

            added.Add(endpoint);
        }

        return (added, skipped);
    }

    private static string Key(EndpointTarget endpoint) => $"{endpoint.Host}\n{endpoint.Port}\n{(int)endpoint.Mode}";

    private static string Csv(string value)
    {
        if (value.Contains('"') || value.Contains(',') || value.Contains('\n'))
            return "\"" + value.Replace("\"", "\"\"") + "\"";
        return value;
    }
}
