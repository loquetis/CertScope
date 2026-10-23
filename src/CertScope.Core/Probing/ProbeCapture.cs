using System.Security.Cryptography.X509Certificates;

namespace CertScope.Core.Probing;

public sealed class ProbeCapture : IDisposable
{
    private readonly List<X509Certificate2> _owned = new();
    private bool _disposed;

    public bool Success { get; private set; }
    public string? FailureReason { get; private set; }
    public X509Certificate2? Leaf { get; private set; }
    public IReadOnlyList<X509Certificate2> Presented { get; private set; } = Array.Empty<X509Certificate2>();
    public string? TlsVersion { get; private set; }
    public string? CipherSuite { get; private set; }

    public static ProbeCapture Failed(string reason) => new()
    {
        Success = false,
        FailureReason = reason
    };

    public static ProbeCapture Succeeded(
        X509Certificate2 leaf,
        IEnumerable<X509Certificate2>? presented,
        string? tlsVersion,
        string? cipherSuite = null)
    {
        var capture = new ProbeCapture
        {
            Success = true,
            TlsVersion = tlsVersion,
            CipherSuite = cipherSuite
        };
        var ownedLeaf = capture.Own(leaf);
        capture.Leaf = ownedLeaf;
        var extras = new List<X509Certificate2>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            ownedLeaf.Thumbprint ?? ""
        };
        if (presented is not null)
        {
            foreach (var certificate in presented)
            {
                var copy = new X509Certificate2(certificate.GetRawCertData());
                if (!seen.Add(copy.Thumbprint ?? ""))
                {
                    copy.Dispose();
                    continue;
                }

                capture._owned.Add(copy);
                extras.Add(copy);
            }
        }

        capture.Presented = extras;
        return capture;
    }

    private X509Certificate2 Own(X509Certificate2 certificate)
    {
        var copy = new X509Certificate2(certificate.GetRawCertData());
        _owned.Add(copy);
        return copy;
    }

    public void Dispose()
    {
        if (_disposed)
            return;
        _disposed = true;
        foreach (var certificate in _owned)
            certificate.Dispose();
        _owned.Clear();
    }
}
