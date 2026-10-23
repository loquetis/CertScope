using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using CertScope.Core.Models;

namespace CertScope.Core.Probing;

internal static class ProtocolPreludes
{
    public static async Task<Stream> PrepareAsync(Stream stream, EndpointTarget target, CancellationToken cancellationToken)
    {
        switch (target.Mode)
        {
            case TlsProbeMode.SmtpStartTls:
                await SmtpAsync(stream, cancellationToken).ConfigureAwait(false);
                return stream;
            case TlsProbeMode.ImapStartTls:
                await ImapAsync(stream, cancellationToken).ConfigureAwait(false);
                return stream;
            case TlsProbeMode.Pop3StartTls:
                await Pop3Async(stream, cancellationToken).ConfigureAwait(false);
                return stream;
            case TlsProbeMode.RdpTls:
                return await RdpNegotiation.CompleteAsync(stream, cancellationToken).ConfigureAwait(false);
            default:
                return stream;
        }
    }

    private static async Task SmtpAsync(Stream stream, CancellationToken cancellationToken)
    {
        var greeting = await ReadSmtpAsync(stream, cancellationToken).ConfigureAwait(false);
        if (!LastCode(greeting, "220"))
            throw new InvalidOperationException($"The server did not send an SMTP greeting ({Preview(greeting)}).");

        await WriteAsync(stream, "EHLO certscope.local\r\n", cancellationToken).ConfigureAwait(false);
        var ehlo = await ReadSmtpAsync(stream, cancellationToken).ConfigureAwait(false);
        if (!LastCode(ehlo, "250"))
        {
            await WriteAsync(stream, "HELO certscope.local\r\n", cancellationToken).ConfigureAwait(false);
            var helo = await ReadSmtpAsync(stream, cancellationToken).ConfigureAwait(false);
            if (!LastCode(helo, "250"))
                throw new InvalidOperationException($"The server rejected EHLO/HELO ({Preview(helo)}).");
        }

        await WriteAsync(stream, "STARTTLS\r\n", cancellationToken).ConfigureAwait(false);
        var ready = await ReadSmtpAsync(stream, cancellationToken).ConfigureAwait(false);
        if (!LastCode(ready, "220"))
            throw new InvalidOperationException($"The server refused STARTTLS ({Preview(ready)}).");
    }

    private static async Task ImapAsync(Stream stream, CancellationToken cancellationToken)
    {
        var greeting = await ReadLineAsync(stream, cancellationToken).ConfigureAwait(false);
        if (!greeting.StartsWith("* OK", StringComparison.OrdinalIgnoreCase)
            && !greeting.StartsWith("* PREAUTH", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException($"The server did not send an IMAP greeting ({TrimPreview(greeting)}).");

        await WriteAsync(stream, "a001 STARTTLS\r\n", cancellationToken).ConfigureAwait(false);
        string line;
        do
        {
            line = await ReadLineAsync(stream, cancellationToken).ConfigureAwait(false);
        }
        while (!line.StartsWith("a001 ", StringComparison.OrdinalIgnoreCase) && !line.StartsWith("a001", StringComparison.OrdinalIgnoreCase));

        if (!line.StartsWith("a001 OK", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException($"The server refused STARTTLS ({TrimPreview(line)}).");
    }

    private static async Task Pop3Async(Stream stream, CancellationToken cancellationToken)
    {
        var greeting = await ReadLineAsync(stream, cancellationToken).ConfigureAwait(false);
        if (!greeting.StartsWith("+OK", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException($"The server did not send a POP3 greeting ({TrimPreview(greeting)}).");

        await WriteAsync(stream, "STLS\r\n", cancellationToken).ConfigureAwait(false);
        var reply = await ReadLineAsync(stream, cancellationToken).ConfigureAwait(false);
        if (!reply.StartsWith("+OK", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException($"The server refused STLS ({TrimPreview(reply)}).");
    }

    private static async Task<List<string>> ReadSmtpAsync(Stream stream, CancellationToken cancellationToken)
    {
        var lines = new List<string>();
        for (var i = 0; i < 40; i++)
        {
            var line = await ReadLineAsync(stream, cancellationToken).ConfigureAwait(false);
            lines.Add(line);
            if (line.Length < 4 || line[3] == ' ')
                break;
        }

        return lines;
    }

    private static bool LastCode(IReadOnlyList<string> lines, string code)
        => lines.Count > 0 && lines[^1].StartsWith(code + " ", StringComparison.Ordinal);

    private static string Preview(IReadOnlyList<string> lines)
        => lines.Count == 0 ? "no reply" : TrimPreview(lines[^1]);

    private static string TrimPreview(string line)
    {
        var text = line.Trim();
        return text.Length <= 180 ? text : text[..180];
    }

    internal static async Task<string> ReadLineAsync(Stream stream, CancellationToken cancellationToken)
    {
        var buffer = new byte[1];
        var builder = new StringBuilder();
        while (builder.Length < 8192)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(0, 1), cancellationToken).ConfigureAwait(false);
            if (read == 0)
                throw new IOException("The server closed the connection.");
            if (buffer[0] == (byte)'\n')
                break;
            if (buffer[0] != (byte)'\r')
                builder.Append((char)buffer[0]);
        }

        return builder.ToString();
    }

    internal static Task WriteAsync(Stream stream, string text, CancellationToken cancellationToken)
    {
        var bytes = Encoding.ASCII.GetBytes(text);
        return stream.WriteAsync(bytes, cancellationToken).AsTask();
    }
}

internal static class RdpNegotiation
{
    // MS-RDPBCGR: TPKT + X.224 Connection Request + RDP_NEG_REQ asking for PROTOCOL_SSL.
    internal static readonly byte[] ClientRequest =
    {
        0x03, 0x00, 0x00, 0x13,
        0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x08, 0x00,
        0x01, 0x00, 0x00, 0x00
    };

    public static async Task<Stream> CompleteAsync(Stream stream, CancellationToken cancellationToken)
    {
        await stream.WriteAsync(ClientRequest, cancellationToken).ConfigureAwait(false);
        var first = new byte[1];
        var read = await stream.ReadAsync(first.AsMemory(0, 1), cancellationToken).ConfigureAwait(false);
        if (read == 0)
            throw new IOException("The server closed the connection during the RDP negotiation.");

        if (first[0] == 0x16)
            return new PrefixedStream(stream, first);

        if (first[0] != 0x03)
            throw new InvalidOperationException("The server did not answer the RDP connection request with TLS.");

        var header = new byte[3];
        await ReadExactAsync(stream, header, cancellationToken).ConfigureAwait(false);
        var length = (header[1] << 8) | header[2];
        var remaining = length - 4;
        if (remaining < 0 || remaining > 4096)
            throw new InvalidOperationException("The RDP negotiation response was not a valid TPKT packet.");
        if (remaining > 0)
        {
            var body = new byte[remaining];
            await ReadExactAsync(stream, body, cancellationToken).ConfigureAwait(false);
        }

        return stream;
    }

    private static async Task ReadExactAsync(Stream stream, byte[] buffer, CancellationToken cancellationToken)
    {
        var offset = 0;
        while (offset < buffer.Length)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(offset), cancellationToken).ConfigureAwait(false);
            if (read == 0)
                throw new IOException("The server closed the connection during the RDP negotiation.");
            offset += read;
        }
    }
}

internal sealed class PrefixedStream : Stream
{
    private readonly Stream _inner;
    private readonly byte[] _prefix;
    private int _prefixOffset;

    public PrefixedStream(Stream inner, byte[] prefix)
    {
        _inner = inner;
        _prefix = prefix;
    }

    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => true;
    public override long Length => throw new NotSupportedException();
    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override void Flush() => _inner.Flush();
    public override Task FlushAsync(CancellationToken cancellationToken) => _inner.FlushAsync(cancellationToken);
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    public override int Read(Span<byte> buffer)
    {
        var fromPrefix = TakePrefix(buffer);
        if (fromPrefix == buffer.Length)
            return fromPrefix;
        var fromInner = _inner.Read(buffer[fromPrefix..]);
        return fromPrefix + fromInner;
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        var fromPrefix = TakePrefix(buffer.Span);
        if (fromPrefix == buffer.Length)
            return fromPrefix;
        var fromInner = await _inner.ReadAsync(buffer[fromPrefix..], cancellationToken).ConfigureAwait(false);
        return fromPrefix + fromInner;
    }

    public override void Write(byte[] buffer, int offset, int count) => _inner.Write(buffer, offset, count);
    public override void Write(ReadOnlySpan<byte> buffer) => _inner.Write(buffer);
    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        => _inner.WriteAsync(buffer, cancellationToken);

    private int TakePrefix(Span<byte> buffer)
    {
        if (_prefixOffset >= _prefix.Length || buffer.Length == 0)
            return 0;
        var count = Math.Min(buffer.Length, _prefix.Length - _prefixOffset);
        _prefix.AsSpan(_prefixOffset, count).CopyTo(buffer);
        _prefixOffset += count;
        return count;
    }

    protected override void Dispose(bool disposing) => base.Dispose(disposing);
}

internal static class ProbeErrors
{
    public static string Explain(Exception exception, EndpointTarget target)
    {
        if (exception is OperationCanceledException)
            return "Check cancelled.";

        for (var current = exception; current is not null; current = current.InnerException)
        {
            if (current is SocketException socket)
            {
                return socket.SocketErrorCode switch
                {
                    SocketError.HostNotFound or SocketError.NoData or SocketError.TryAgain
                        => $"Could not resolve {target.Host}.",
                    SocketError.ConnectionRefused
                        => $"Connection refused by {target.Host}:{target.Port}.",
                    SocketError.TimedOut or SocketError.NetworkUnreachable or SocketError.HostUnreachable
                        => $"Could not reach {target.Host}:{target.Port}.",
                    _ => $"Could not connect to {target.Host}:{target.Port}. {socket.Message}"
                };
            }
        }

        if (exception is InvalidOperationException or IOException)
            return exception.Message;

        if (exception is AuthenticationException || exception.InnerException is AuthenticationException)
            return $"The TLS handshake with {target.Host}:{target.Port} failed. {exception.Message}";

        return $"Could not check {target.Host}:{target.Port}. {exception.Message}";
    }
}
