using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using CertScope.Core.Models;

namespace CertScope.Core.Probing;

public sealed class TlsEndpointProbe : IEndpointProbe
{
    public async Task<ProbeCapture> ProbeAsync(EndpointTarget target, TimeSpan timeout, CancellationToken cancellationToken)
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        if (timeout > TimeSpan.Zero)
            timeoutCts.CancelAfter(timeout);

        var token = timeoutCts.Token;
        TcpClient? tcp = null;
        X509Certificate2? leaf = null;
        var presented = new List<X509Certificate2>();
        try
        {
            tcp = new TcpClient { NoDelay = true };
            await tcp.ConnectAsync(target.Host, target.Port, token).ConfigureAwait(false);
            var prepared = await ProtocolPreludes.PrepareAsync(tcp.GetStream(), target, token).ConfigureAwait(false);
            using var ssl = new SslStream(prepared, true);
            var options = new SslClientAuthenticationOptions
            {
                TargetHost = target.Host,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                RemoteCertificateValidationCallback = (_, certificate, chain, _) =>
                {
                    leaf = CopyCertificate(certificate);
                    if (chain is not null)
                    {
                        foreach (var element in chain.ChainElements)
                        {
                            var copy = CopyCertificate(element.Certificate);
                            if (copy is not null)
                                presented.Add(copy);
                        }
                    }

                    return true;
                }
            };

            await ssl.AuthenticateAsClientAsync(options, token).ConfigureAwait(false);
            if (leaf is null)
                return ProbeCapture.Failed($"The server {target.Host}:{target.Port} did not present a certificate.");

            return ProbeCapture.Succeeded(
                leaf,
                presented,
                DescribeProtocol(ssl.SslProtocol),
                ssl.NegotiatedCipherSuite.ToString());
        }
        catch (Exception ex) when (ex is OperationCanceledException or TimeoutException)
        {
            if (cancellationToken.IsCancellationRequested)
                return ProbeCapture.Failed("Check cancelled.");
            var seconds = Math.Max(1, (int)Math.Round(timeout.TotalSeconds));
            return ProbeCapture.Failed($"Timed out after {seconds} seconds waiting for a response from {target.Host}:{target.Port}.");
        }
        catch (Exception ex)
        {
            return ProbeCapture.Failed(ProbeErrors.Explain(ex, target));
        }
        finally
        {
            leaf?.Dispose();
            foreach (var certificate in presented)
                certificate.Dispose();
            tcp?.Dispose();
        }
    }

    private static X509Certificate2? CopyCertificate(X509Certificate? certificate)
    {
        if (certificate is null)
            return null;
        try
        {
            var raw = certificate.Export(X509ContentType.Cert);
            return raw is { Length: > 0 } ? new X509Certificate2(raw) : null;
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    private static string DescribeProtocol(SslProtocols protocol)
    {
        var name = protocol.ToString();
        return name switch
        {
            "Tls13" => "TLS 1.3",
            "Tls12" => "TLS 1.2",
            "Tls11" => "TLS 1.1",
            "Tls" => "TLS 1.0",
            _ => string.IsNullOrWhiteSpace(name) ? "" : name
        };
    }
}
