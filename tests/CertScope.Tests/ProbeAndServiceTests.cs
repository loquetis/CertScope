using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using CertScope.Core.Certificates;
using CertScope.Core.Checking;
using CertScope.Core.Evaluation;
using CertScope.Core.Models;
using CertScope.Core.Probing;

namespace CertScope.Tests;

public class ProbeAndServiceTests
{
    [Fact]
    public void Rdp_negotiation_requests_tls()
    {
        Assert.Equal(19, RdpNegotiation.ClientRequest.Length);
        Assert.Equal(0x03, RdpNegotiation.ClientRequest[0]);
        Assert.Equal(0x13, RdpNegotiation.ClientRequest[3]);
        Assert.Equal(0xE0, RdpNegotiation.ClientRequest[5]);
        Assert.Equal(0x01, RdpNegotiation.ClientRequest[11]);
        Assert.Equal(new byte[] { 0x01, 0x00, 0x00, 0x00 }, RdpNegotiation.ClientRequest[^4..]);
    }

    [Fact]
    public async Task Direct_tls_probe_reads_the_server_certificate()
    {
        await using var server = await LocalTlsServer.StartAsync(async (stream, certificate, ct) =>
        {
            using var ssl = new SslStream(stream, true);
            await ssl.AuthenticateAsServerAsync(ServerOptions(certificate), ct);
        });

        using var capture = await new TlsEndpointProbe().ProbeAsync(server.Target(TlsProbeMode.Direct), TimeSpan.FromSeconds(15), CancellationToken.None);
        Assert.True(capture.Success, capture.FailureReason);
        Assert.Contains("localhost", capture.Leaf!.Subject, StringComparison.Ordinal);
        Assert.Contains("TLS", capture.TlsVersion, StringComparison.Ordinal);
        await server.Completed;
    }

    [Fact]
    public async Task Smtp_starttls_probe_upgrades_after_the_greeting()
    {
        await using var server = await LocalTlsServer.StartAsync(async (stream, certificate, ct) =>
        {
            await ProtocolPreludes.WriteAsync(stream, "220 mail.example.test ESMTP\r\n", ct);
            _ = await ProtocolPreludes.ReadLineAsync(stream, ct);
            await ProtocolPreludes.WriteAsync(stream, "250-mail.example.test\r\n250 STARTTLS\r\n", ct);
            _ = await ProtocolPreludes.ReadLineAsync(stream, ct);
            await ProtocolPreludes.WriteAsync(stream, "220 Ready\r\n", ct);
            using var ssl = new SslStream(stream, true);
            await ssl.AuthenticateAsServerAsync(ServerOptions(certificate), ct);
        });

        using var capture = await new TlsEndpointProbe().ProbeAsync(server.Target(TlsProbeMode.SmtpStartTls), TimeSpan.FromSeconds(15), CancellationToken.None);
        Assert.True(capture.Success, capture.FailureReason);
        await server.Completed;
    }

    [Fact]
    public async Task Imap_starttls_probe_upgrades()
    {
        await using var server = await LocalTlsServer.StartAsync(async (stream, certificate, ct) =>
        {
            await ProtocolPreludes.WriteAsync(stream, "* OK ready\r\n", ct);
            _ = await ProtocolPreludes.ReadLineAsync(stream, ct);
            await ProtocolPreludes.WriteAsync(stream, "a001 OK Begin TLS now\r\n", ct);
            using var ssl = new SslStream(stream, true);
            await ssl.AuthenticateAsServerAsync(ServerOptions(certificate), ct);
        });

        using var capture = await new TlsEndpointProbe().ProbeAsync(server.Target(TlsProbeMode.ImapStartTls), TimeSpan.FromSeconds(15), CancellationToken.None);
        Assert.True(capture.Success, capture.FailureReason);
        await server.Completed;
    }

    [Fact]
    public async Task Pop3_stls_probe_upgrades()
    {
        await using var server = await LocalTlsServer.StartAsync(async (stream, certificate, ct) =>
        {
            await ProtocolPreludes.WriteAsync(stream, "+OK POP3 ready\r\n", ct);
            _ = await ProtocolPreludes.ReadLineAsync(stream, ct);
            await ProtocolPreludes.WriteAsync(stream, "+OK STLS\r\n", ct);
            using var ssl = new SslStream(stream, true);
            await ssl.AuthenticateAsServerAsync(ServerOptions(certificate), ct);
        });

        using var capture = await new TlsEndpointProbe().ProbeAsync(server.Target(TlsProbeMode.Pop3StartTls), TimeSpan.FromSeconds(15), CancellationToken.None);
        Assert.True(capture.Success, capture.FailureReason);
        await server.Completed;
    }

    [Fact]
    public async Task Rdp_probe_negotiates_before_tls()
    {
        await using var server = await LocalTlsServer.StartAsync(async (stream, certificate, ct) =>
        {
            var request = new byte[RdpNegotiation.ClientRequest.Length];
            var offset = 0;
            while (offset < request.Length)
            {
                var read = await stream.ReadAsync(request.AsMemory(offset), ct);
                if (read == 0)
                    throw new IOException("client closed");
                offset += read;
            }

            Assert.Equal(RdpNegotiation.ClientRequest, request);
            byte[] response =
            {
                0x03, 0x00, 0x00, 0x13,
                0x0e, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x02, 0x00, 0x08, 0x00,
                0x01, 0x00, 0x00, 0x00
            };
            await stream.WriteAsync(response, ct);
            using var ssl = new SslStream(stream, true);
            await ssl.AuthenticateAsServerAsync(ServerOptions(certificate), ct);
        });

        using var capture = await new TlsEndpointProbe().ProbeAsync(server.Target(TlsProbeMode.RdpTls), TimeSpan.FromSeconds(15), CancellationToken.None);
        Assert.True(capture.Success, capture.FailureReason);
        await server.Completed;
    }

    [Fact]
    public async Task Closed_port_is_a_connection_error()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        using var capture = await new TlsEndpointProbe().ProbeAsync(
            new EndpointTarget("127.0.0.1", port, TlsProbeMode.Direct, "127.0.0.1"),
            TimeSpan.FromSeconds(5),
            CancellationToken.None);
        Assert.False(capture.Success);
        Assert.Contains("refused", capture.FailureReason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Smtp_refusal_is_explained()
    {
        await using var server = await LocalTlsServer.StartAsync(async (stream, certificate, ct) =>
        {
            await ProtocolPreludes.WriteAsync(stream, "220 mail.example.test ESMTP\r\n", ct);
            _ = await ProtocolPreludes.ReadLineAsync(stream, ct);
            await ProtocolPreludes.WriteAsync(stream, "250 STARTTLS\r\n", ct);
            _ = await ProtocolPreludes.ReadLineAsync(stream, ct);
            await ProtocolPreludes.WriteAsync(stream, "454 TLS not available\r\n", ct);
        });

        using var capture = await new TlsEndpointProbe().ProbeAsync(server.Target(TlsProbeMode.SmtpStartTls), TimeSpan.FromSeconds(10), CancellationToken.None);
        Assert.False(capture.Success);
        Assert.Contains("refused STARTTLS", capture.FailureReason, StringComparison.OrdinalIgnoreCase);
        await server.Completed;
    }

    [Fact]
    public async Task Service_preserves_order_and_evaluates_probe_results()
    {
        var now = DateTimeOffset.UtcNow;
        using var certificate = CertificateFactory.Create(new CertificateSpec
        {
            CommonName = "order.example",
            DnsNames = new[] { "order.example" },
            NotBefore = now.AddDays(-1),
            NotAfter = now.AddDays(5)
        });
        var probe = new ScriptedProbe((target, token) =>
        {
            if (target.Port == 1)
                return Task.FromResult(ProbeCapture.Failed("no listener"));
            return Task.FromResult(ProbeCapture.Succeeded(certificate, null, "TLS 1.2"));
        });
        var service = new EndpointCheckService(probe);
        var targets = new[]
        {
            new EndpointTarget("slow.example", 1, TlsProbeMode.Direct, "slow.example:1"),
            new EndpointTarget("order.example", 443, TlsProbeMode.Direct, "order.example")
        };
        var progress = new List<int>();
        var results = await service.CheckAllAsync(
            targets,
            new ThresholdSettings(),
            TimeSpan.FromSeconds(5),
            maxParallel: 2,
            new Progress<CheckProgress>(update => progress.Add(update.Completed)),
            CancellationToken.None);

        Assert.Equal("slow.example", results[0].Host);
        Assert.Equal(CheckStatus.Error, results[0].Status);
        Assert.Equal("order.example", results[1].Host);
        Assert.Equal(CheckStatus.Expiring, results[1].Status);
        Assert.True(results[1].IsCritical);
        Assert.Contains("self-signed", string.Join(" ", results[1].Problems), StringComparison.OrdinalIgnoreCase);
        Assert.Equal(new[] { 1, 2 }, progress.OrderBy(value => value).ToArray());
    }

    [Fact]
    public async Task Cancellation_marks_unfinished_checks()
    {
        var probe = new ScriptedProbe(async (_, token) =>
        {
            await Task.Delay(Timeout.Infinite, token);
            return ProbeCapture.Failed("not reached");
        });
        using var cts = new CancellationTokenSource();
        var service = new EndpointCheckService(probe);
        var targets = Enumerable.Range(0, 4)
            .Select(index => new EndpointTarget($"h{index}.example", 443, TlsProbeMode.Direct, $"h{index}.example"))
            .ToArray();
        var running = service.CheckAllAsync(targets, new ThresholdSettings(), TimeSpan.FromSeconds(30), 2, null, cts.Token);
        await Task.Delay(100);
        cts.Cancel();
        var results = await running;
        Assert.All(results, result =>
        {
            Assert.Equal(CheckStatus.Error, result.Status);
            Assert.Contains("cancelled", result.Error, StringComparison.OrdinalIgnoreCase);
        });
    }

    private static SslServerAuthenticationOptions ServerOptions(X509Certificate2 certificate) => new()
    {
        ServerCertificate = certificate,
        EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
        CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
        ClientCertificateRequired = false
    };

    private sealed class ScriptedProbe : IEndpointProbe
    {
        private readonly Func<EndpointTarget, CancellationToken, Task<ProbeCapture>> _handler;

        public ScriptedProbe(Func<EndpointTarget, CancellationToken, Task<ProbeCapture>> handler) => _handler = handler;

        public Task<ProbeCapture> ProbeAsync(EndpointTarget target, TimeSpan timeout, CancellationToken cancellationToken)
            => _handler(target, cancellationToken);
    }

    private sealed class LocalTlsServer : IAsyncDisposable
    {
        private readonly TcpListener _listener;
        private readonly X509Certificate2 _certificate;
        private readonly Task _completed;

        private LocalTlsServer(TcpListener listener, X509Certificate2 certificate, Task completed)
        {
            _listener = listener;
            _certificate = certificate;
            _completed = completed;
        }

        public Task Completed => _completed;
        public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

        public static Task<LocalTlsServer> StartAsync(Func<Stream, X509Certificate2, CancellationToken, Task> session)
        {
            var certificate = CertificateFactory.Create(new CertificateSpec
            {
                CommonName = "localhost",
                DnsNames = new[] { "localhost" },
                IpAddresses = new[] { IPAddress.Loopback },
                NotBefore = DateTimeOffset.UtcNow.AddDays(-1),
                NotAfter = DateTimeOffset.UtcNow.AddDays(2)
            });
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var completed = Task.Run(async () =>
            {
                using var client = await listener.AcceptTcpClientAsync();
                using var stream = client.GetStream();
                await session(stream, certificate, CancellationToken.None);
            });
            return Task.FromResult(new LocalTlsServer(listener, certificate, completed));
        }

        public EndpointTarget Target(TlsProbeMode mode)
            => new("127.0.0.1", Port, mode, $"127.0.0.1:{Port}");

        public async ValueTask DisposeAsync()
        {
            _listener.Stop();
            try
            {
                await _completed.WaitAsync(TimeSpan.FromSeconds(5));
            }
            catch (Exception)
            {
                // The assertion on the client result reports the handshake problem.
            }

            _certificate.Dispose();
        }
    }
}
