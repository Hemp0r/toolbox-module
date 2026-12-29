using Org.BouncyCastle.Security;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;

namespace Toolbox.Zertifikate;

/// <param name="Version">Worauf sich beide geeinigt haben, etwa "1.0". Gesetzt, sobald der Server sie nennt, auch wenn es danach scheitert.</param>
/// <param name="Certificates">Was er geschickt hat, sein eigenes zuerst; leer, wenn es dazu nicht kam.</param>
/// <param name="Failure">Warum es keine Version gibt: <see cref="LegacyTls.RefusedVersion"/> oder eine der <see cref="Codes"/>.</param>
internal sealed record LegacyAnswer(string? Version, string? Cipher, IReadOnlyList<byte[]> Certificates, string? Failure);

/// <summary>
/// Der Anfang einer TLS-Verbindung mit BouncyCastle. .NET kann TLS 1.0 und 1.1 je nach System nicht mehr, und sein Fehler sähe aus wie eine
/// Ablehnung durch den Server.
/// </summary>
internal static class LegacyTls
{
    /// <summary>Der Server hat klar gesagt, dass er keine der angebotenen Versionen spricht.</summary>
    public const string RefusedVersion = "refused_version";

    public static readonly ProtocolVersion[] AllVersions =
        [ProtocolVersion.TLSv13, ProtocolVersion.TLSv12, ProtocolVersion.TLSv11, ProtocolVersion.TLSv10];

    /// <summary>
    /// Was BouncyCastle von sich aus nicht anbietet. Ohne AES-256 scheitern streng eingestellte Server, ohne den Rest manche alte Geräte. Unsicher
    /// darf es sein: Über diese Verbindung geht nichts außer der Begrüßung.
    /// </summary>
    private static readonly int[] MoreSuites =
    [
        CipherSuite.TLS_AES_256_GCM_SHA384,
        CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        CipherSuite.TLS_DHE_RSA_WITH_AES_256_GCM_SHA384, CipherSuite.TLS_RSA_WITH_AES_256_GCM_SHA384,
        CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384, CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384,
        CipherSuite.TLS_DHE_RSA_WITH_AES_256_CBC_SHA256, CipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA256,
        CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA, CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
        CipherSuite.TLS_DHE_RSA_WITH_AES_256_CBC_SHA, CipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA,
        CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384, CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256,
        CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA, CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA,
        CipherSuite.TLS_RSA_WITH_CAMELLIA_256_CBC_SHA, CipherSuite.TLS_RSA_WITH_CAMELLIA_128_CBC_SHA,
        CipherSuite.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA, CipherSuite.TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA, CipherSuite.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
    ];

    // Kennungen der Datensätze, mit denen eine Antwort in TLS anfängt.
    private const byte Alert = 21;
    private const byte Handshake = 22;

    public static string NameOf(ProtocolVersion version) => $"1.{version.MinorVersion - 1}";

    /// <summary>Geht nur so weit wie nötig: bis zur Version oder bis zum Zertifikat. Danach ist die Verbindung nicht mehr zu gebrauchen.</summary>
    /// <param name="serverName">null bei einer IP-Adresse, die gehört nicht in die Anfrage.</param>
    public static async Task<LegacyAnswer> HandshakeAsync(
        Stream stream, string? serverName, ProtocolVersion[] versions, bool untilCertificate, CancellationToken ct)
    {
        var client = new Client(serverName, versions);
        // Ohne eigenen Stream: BouncyCastle rechnet nur, gelesen und geschrieben wird hier. So blockiert nichts.
        var protocol = new TlsClientProtocol();
        var buffer = new byte[16 * 1024];
        byte? first = null;
        string? failure = null;
        try
        {
            protocol.Connect(client);
            while (true)
            {
                while (protocol.GetAvailableOutputBytes() is > 0 and var ready)
                {
                    var written = protocol.ReadOutput(buffer, 0, Math.Min(ready, buffer.Length));
                    await stream.WriteAsync(buffer.AsMemory(0, written), ct);
                }
                if (untilCertificate ? client.Certificates.Count > 0 : client.Version is not null)
                    break;
                var read = await stream.ReadAsync(buffer, ct);
                if (read == 0)
                {
                    failure = Codes.HandshakeFailed;
                    break;
                }
                first ??= buffer[0];
                if (first is not (Alert or Handshake))
                {
                    failure = Codes.NoTls;
                    break;
                }
                protocol.OfferInput(buffer, 0, read);
            }
        }
        // Nennt der Server eine andere Version, lehnt BouncyCastle sie selbst ab, mit demselben Grund.
        catch (Exception ex) when (ex is TlsFatalAlertReceived { AlertDescription: AlertDescription.protocol_version }
            or TlsFatalAlert { AlertDescription: AlertDescription.protocol_version })
        {
            failure = RefusedVersion;
        }
        // Was fremde Server schicken, kann BouncyCastle auch anders als mit einer IOException scheitern lassen.
        catch (Exception ex) when (ex is not (OperationCanceledException or OutOfMemoryException))
        {
            failure = Codes.HandshakeFailed;
        }
        return new LegacyAnswer(client.Version, client.Cipher, client.Certificates, client.Version is null ? failure ?? Codes.HandshakeFailed : null);
    }

    private sealed class Client(string? serverName, ProtocolVersion[] versions) : DefaultTlsClient(new BcTlsCrypto(new SecureRandom()))
    {
        public string? Version { get; private set; }

        public string? Cipher { get; private set; }

        public IReadOnlyList<byte[]> Certificates { get; private set; } = [];

        protected override ProtocolVersion[] GetSupportedVersions() => versions;

        protected override int[] GetSupportedCipherSuites()
            => [.. base.GetSupportedCipherSuites().Union(TlsUtilities.GetSupportedCipherSuites(Crypto, MoreSuites))];

        protected override IList<ServerName>? GetSniServerNames()
            => serverName is null ? null : [new ServerName(NameType.host_name, System.Text.Encoding.ASCII.GetBytes(serverName))];

        public override void NotifyServerVersion(ProtocolVersion serverVersion)
        {
            base.NotifyServerVersion(serverVersion);
            Version = NameOf(serverVersion);
        }

        public override void NotifySelectedCipherSuite(int selectedCipherSuite)
        {
            base.NotifySelectedCipherSuite(selectedCipherSuite);
            // Dieselben Namen wie bei .NET.
            Cipher = ((System.Net.Security.TlsCipherSuite)selectedCipherSuite).ToString();
        }

        public override TlsAuthentication GetAuthentication() => new Authentication(this);

        private sealed class Authentication(Client client) : TlsAuthentication
        {
            /// <summary>Angenommen wird jedes. Was daran nicht stimmt, soll der Nutzer gerade sehen, und Vertrauliches geht hier nicht hinaus.</summary>
            public void NotifyServerCertificate(TlsServerCertificate serverCertificate)
                => client.Certificates = [.. serverCertificate.Certificate.GetCertificateList().Select(c => c.GetEncoded())];

            public TlsCredentials? GetClientCredentials(CertificateRequest certificateRequest) => null;
        }
    }
}
