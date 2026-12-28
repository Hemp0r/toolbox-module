using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.DependencyInjection;

namespace Toolbox.Zertifikate;

/// <summary>Alles, was das Modul kann, für Seite, Skripte und KI-Agenten gleich.</summary>
internal sealed class CertificateChecker(
    Connector connector, [FromKeyedServices("zertifikate")] Func<string, X509Certificate2Collection> lists, TimeProvider time)
{
    private static readonly TimeSpan HandshakeLimit = TimeSpan.FromSeconds(5);

    /// <summary>Dass ein Server nicht antwortet, ist auch ein Ergebnis und kein Fehler.</summary>
    public async Task<CheckResult> CheckAsync(TargetAddress target, CancellationToken ct)
    {
        Connection? connection = null;
        try
        {
            connection = await connector.ConnectAsync(target, ct);
            return Describe(target, connection, await ShakeHandsAsync(target, connection, ct));
        }
        catch (UnreachableException ex)
        {
            return new CheckResult(
                Statuses.Unreachable, [ex.Code], target.Host, target.Port, connection?.Ip.ToString(), AddressesOf(connection),
                null, null, [], null, null, null, null, null, null, [], [], ListDate, Now);
        }
        finally
        {
            connection?.Dispose();
        }
    }

    private static string ListDate => CaLists.Date.ToString("yyyy-MM-dd");

    private DateTime Now => time.GetUtcNow().UtcDateTime;

    private static IReadOnlyList<string> AddressesOf(Connection? connection) => [.. connection?.Addresses.Select(ip => ip.ToString()) ?? []];

    private CheckResult Describe(TargetAddress target, Connection connection, Handshake seen)
    {
        var now = Now;
        var leaf = seen.Certificates[0];
        var verdict = Chains.Judge(leaf, seen.Certificates, target.Host, now, lists);
        return new CheckResult(
            Codes.StatusOf(verdict.Problems), verdict.Problems, target.Host, target.Port, connection.Ip.ToString(), AddressesOf(connection),
            seen.Version, seen.Cipher, CertificateReader.NamesOf(leaf), leaf.NotBefore.ToUniversalTime(), leaf.NotAfter.ToUniversalTime(),
            Chains.DaysLeft(leaf, now), CertificateReader.IssuerOf(leaf), verdict.MissingIntermediate, verdict.ChainError,
            [.. seen.Certificates.Select(CertificateReader.Read)], verdict.Chain, ListDate, now);
    }

    private async Task<Handshake> ShakeHandsAsync(TargetAddress target, Connection connection, CancellationToken ct)
    {
        var certificates = new X509Certificate2Collection();
        await using var tls = new SslStream(connection.Stream, leaveInnerStreamOpen: true);
        var options = new SslClientAuthenticationOptions
        {
            // Eine IP-Adresse schickt .NET nicht als Namen mit.
            TargetHost = target.Host,
            CertificateChainPolicy = new X509ChainPolicy
            {
                DisableCertificateDownloads = true, RevocationMode = X509RevocationMode.NoCheck,
            },
            // Hier geht nichts Vertrauliches hinaus. Was an dem Zertifikat nicht stimmt, soll der Nutzer gerade sehen.
            RemoteCertificateValidationCallback = (_, leaf, chain, _) =>
            {
                if (leaf is null)
                    return false;
                certificates.Clear();
                certificates.Add(X509CertificateLoader.LoadCertificate(leaf.GetRawCertData()));
                foreach (var other in chain?.ChainPolicy.ExtraStore ?? [])
                    certificates.Add(X509CertificateLoader.LoadCertificate(other.RawData));
                return true;
            },
        };
        try
        {
            await Deadline.RunAsync(token => tls.AuthenticateAsClientAsync(options, token), HandshakeLimit, time, ct);
        }
        catch (TimeoutException)
        {
            throw new UnreachableException(Codes.Timeout);
        }
        catch (Exception ex) when (ex is AuthenticationException or IOException)
        {
            throw new UnreachableException(Codes.NoTls);
        }
        return new Handshake(NameOf(tls.SslProtocol), tls.NegotiatedCipherSuite.ToString(), certificates);
    }

    private static string NameOf(SslProtocols version) => version switch
    {
        SslProtocols.Tls13 => "1.3",
        SslProtocols.Tls12 => "1.2",
#pragma warning disable SYSLIB0039 // Nur zum Benennen.
        SslProtocols.Tls11 => "1.1",
        SslProtocols.Tls => "1.0",
#pragma warning restore SYSLIB0039
        _ => version.ToString(),
    };

    /// <param name="Certificates">Das des Servers zuerst, nie leer.</param>
    private sealed record Handshake(string? Version, string? Cipher, X509Certificate2Collection Certificates);
}
