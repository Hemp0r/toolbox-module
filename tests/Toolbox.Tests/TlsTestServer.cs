using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;

namespace Toolbox.Tests;

/// <summary>
/// Ein Server auf diesem Rechner, der sich so verhält, wie der Test es braucht. TLS kommt von BouncyCastle: Was .NET kann, hängt vom
/// System ab, und TLS 1.0 kann es fast nirgends mehr.
/// </summary>
internal sealed class TlsTestServer : IDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly Action<Stream> _serve;
    private readonly ConcurrentBag<string?> _names = [];
    private int _connections;
    private int _open;

    /// <param name="serve">Bedient eine Verbindung. Danach wird sie geschlossen.</param>
    public TlsTestServer(Action<Stream> serve)
    {
        _serve = serve;
        _listener.Start();
        _ = AcceptAsync();
    }

    /// <param name="chain">Was der Server nach seinem eigenen Zertifikat schickt.</param>
    /// <param name="suites">Womit er verschlüsselt, ohne Angabe mit AES-128.</param>
    public TlsTestServer(
        X509Certificate2 leaf, X509Certificate2[] chain, ProtocolVersion[]? versions = null, bool wantsClientCertificate = false,
        int[]? suites = null)
    {
        _serve = stream =>
        {
            var server = new Server([leaf, .. chain], versions ?? ProtocolVersion.TLSv13.DownTo(ProtocolVersion.TLSv10), wantsClientCertificate, _names,
                suites ?? [CipherSuite.TLS_AES_128_GCM_SHA256, CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA]);
            new TlsServerProtocol(stream).Accept(server);
        };
        _listener.Start();
        _ = AcceptAsync();
    }

    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

    public int Connections => Volatile.Read(ref _connections);

    /// <summary>Verbindungen, die noch keine Seite beendet hat.</summary>
    public int Open => Volatile.Read(ref _open);

    /// <summary>Nach welchen Namen Clients gefragt haben, null ohne Namen.</summary>
    public IReadOnlyCollection<string?> Names => _names;

    /// <summary>Nimmt an und sagt nie etwas.</summary>
    public static TlsTestServer Silent() => new(ReadToEnd);

    public static TlsTestServer Http() => new(stream =>
    {
        stream.ReadExactly(new byte[5]);
        stream.Write("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n"u8);
        ReadToEnd(stream);
    });

    /// <summary>Liest den Anfang und legt auf.</summary>
    public static TlsTestServer HangingUp() => new(ReadHello);

    public static TlsTestServer Refusing(short alert) => new(stream =>
    {
        ReadHello(stream);
        stream.Write([21, 3, 3, 0, 2, 2, (byte)alert]);
        ReadToEnd(stream);
    });

    public static void ReadHello(Stream stream)
    {
        var header = new byte[5];
        stream.ReadExactly(header);
        stream.ReadExactly(new byte[header[3] << 8 | header[4]]);
    }

    private static void ReadToEnd(Stream stream)
    {
        while (stream.Read(new byte[1024]) > 0)
        {
        }
    }

    private async Task AcceptAsync()
    {
        try
        {
            while (true)
            {
                var client = await _listener.AcceptTcpClientAsync();
                Interlocked.Increment(ref _connections);
                Interlocked.Increment(ref _open);
                new Thread(() =>
                {
                    try
                    {
                        using (client)
                            _serve(client.GetStream());
                    }
                    catch (Exception)
                    {
                        // Der Client darf jederzeit gehen, und manche sollen scheitern.
                    }
                    finally
                    {
                        Interlocked.Decrement(ref _open);
                    }
                }) { IsBackground = true }.Start();
            }
        }
        catch (Exception ex) when (ex is SocketException or ObjectDisposedException)
        {
        }
    }

    public void Dispose() => _listener.Dispose();

    private sealed class Server(
        X509Certificate2[] chain, ProtocolVersion[] versions, bool wantsClientCertificate, ConcurrentBag<string?> names, int[] suites)
        : DefaultTlsServer(new BcTlsCrypto(new SecureRandom()))
    {
        protected override ProtocolVersion[] GetSupportedVersions() => versions;

        protected override int[] GetSupportedCipherSuites() => suites;

        public override void ProcessClientExtensions(IDictionary<int, byte[]> extensions)
        {
            names.Add(TlsExtensionsUtilities.GetServerNameExtensionClient(extensions)?
                .Select(name => System.Text.Encoding.ASCII.GetString(name.NameData)).FirstOrDefault());
            base.ProcessClientExtensions(extensions);
        }

        public override TlsCredentials GetCredentials()
        {
            var crypto = (BcTlsCrypto)Crypto;
            var modern = TlsUtilities.IsTlsV13(m_context);
            var entries = chain.Select(c => new CertificateEntry(new BcTlsCertificate(crypto, c.RawData), null)).ToArray();
            var certificate = modern ? new Certificate([], entries) : new Certificate([.. entries.Select(e => e.Certificate)]);
            var algorithm = modern ? SignatureAndHashAlgorithm.rsa_pss_rsae_sha256
                : TlsUtilities.IsTlsV12(m_context) ? new SignatureAndHashAlgorithm(HashAlgorithm.sha256, SignatureAlgorithm.rsa) : null;
            return new BcDefaultTlsCredentialedSigner(
                new TlsCryptoParameters(m_context), crypto, PrivateKeyFactory.CreateKey(TestCa.PrivateKey), certificate, algorithm);
        }

        public override Org.BouncyCastle.Tls.CertificateRequest? GetCertificateRequest()
            => wantsClientCertificate
                ? new Org.BouncyCastle.Tls.CertificateRequest(
                    [ClientCertificateType.rsa_sign], TlsUtilities.GetDefaultSupportedSignatureAlgorithms(m_context), null)
                : null;

        public override void NotifyClientCertificate(Certificate clientCertificate)
        {
            if (clientCertificate.IsEmpty)
                throw new TlsFatalAlert(AlertDescription.handshake_failure);
        }
    }
}
