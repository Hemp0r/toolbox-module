using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.DependencyInjection;

namespace Toolbox.Zertifikate;

/// <summary>Alles, was das Modul kann, für Seite, Skripte und KI-Agenten gleich.</summary>
internal sealed class CertificateChecker(
    Connector connector, [FromKeyedServices("zertifikate")] Func<string, X509Certificate2Collection> lists, TimeProvider time)
{
    private static readonly TimeSpan HandshakeLimit = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan VersionsLimit = TimeSpan.FromSeconds(20);
    private static readonly string[] OldVersions = ["1.1", "1.0"];

    /// <summary>Dass ein Server nicht antwortet, ist auch ein Ergebnis und kein Fehler.</summary>
    public async Task<CheckResult> CheckAsync(TargetAddress target, CancellationToken ct)
    {
        Connection? connection = null;
        try
        {
            connection = await connector.ConnectAsync(target, ct);
            if (await ShakeHandsAsync(target, connection, ct) is not { } seen)
            {
                // .NET kann nicht mehr alles, was es im Heimnetz gibt. Eine gescheiterte Verbindung ist verbraucht.
                var (addresses, ip) = (connection.Addresses, connection.Ip);
                connection.Dispose();
                connection = (await connector.ConnectAsync(target with { Ip = ip }, ct)).Knowing(addresses);
                seen = await ShakeHandsWithOldServerAsync(target, connection, ct);
            }
            return Describe(target, connection, seen);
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

    /// <summary>Welche Versionen ein Server anbietet. Je Version eine eigene Verbindung, alle gleichzeitig und zum selben Server.</summary>
    public async Task<VersionsResult> VersionsAsync(TargetAddress target, CancellationToken ct)
    {
        VersionsResult Result(string status, IReadOnlyList<string> problems, string? ip, IReadOnlyList<TlsVersion> versions)
            => new(status, problems, target.Host, target.Port, ip, versions, Now);

        Connection first;
        try
        {
            first = await connector.ConnectAsync(target, ct);
        }
        catch (UnreachableException ex)
        {
            return Result(Statuses.Unreachable, [ex.Code], null, []);
        }

        var same = target with { Ip = first.Ip };
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
        using var limit = new CancellationTokenSource(VersionsLimit, time);
        await using var _ = limit.Token.Register(stop.Cancel);
        var answers = await Task.WhenAll(LegacyTls.AllVersions.Select(
            (version, index) => AskAsync(same, index == 0 ? first : null, version, stop.Token)));
        ct.ThrowIfCancellationRequested();

        var versions = LegacyTls.AllVersions.Zip(answers, (version, answer) => new TlsVersion(LegacyTls.NameOf(version), answer switch
        {
            null => TlsVersion.Yes,
            LegacyTls.RefusedVersion => TlsVersion.No,
            _ => TlsVersion.Unknown,
        })).ToList();
        if (versions.All(v => v.Offered != TlsVersion.Yes))
        {
            // Wer auch nur eine Version ablehnt, hat geantwortet und spricht TLS.
            var reason = answers.Contains(LegacyTls.RefusedVersion) ? Codes.HandshakeFailed : answers[0]!;
            return Result(Statuses.Unreachable, [reason], $"{first.Ip}", versions);
        }
        var old = versions.Any(v => v.Offered == TlsVersion.Yes && OldVersions.Contains(v.Version));
        return Result(old ? Statuses.Warning : Statuses.Ok, old ? [Codes.OldTlsOffered] : [], $"{first.Ip}", versions);
    }

    /// <summary>null: Der Server spricht diese Version. Sonst der Grund, warum das nicht feststeht oder nicht so ist.</summary>
    private async Task<string?> AskAsync(
        TargetAddress target, Connection? open, Org.BouncyCastle.Tls.ProtocolVersion version, CancellationToken ct)
    {
        try
        {
            using var connection = open ?? await connector.ConnectAsync(target, ct);
            var answer = await Deadline.RunAsync(
                token => LegacyTls.HandshakeAsync(connection.Stream, NameFor(target), [version], untilCertificate: false, token), HandshakeLimit, time, ct);
            return answer.Failure;
        }
        catch (UnreachableException ex)
        {
            return ex.Code;
        }
        catch (Exception ex) when (ex is TimeoutException or OperationCanceledException)
        {
            return Codes.Timeout;
        }
    }

    private static string? NameFor(TargetAddress target) => target.IsIp ? null : target.Host;

    private static string ListDate => CaLists.Date.ToString("yyyy-MM-dd");

    private DateTime Now => time.GetUtcNow().UtcDateTime;

    private static IReadOnlyList<string> AddressesOf(Connection? connection) => [.. connection?.Addresses.Select(ip => ip.ToString()) ?? []];

    private CheckResult Describe(TargetAddress target, Connection connection, Handshake seen)
    {
        var now = Now;
        var leaf = seen.Certificates[0];
        var verdict = Chains.Judge(leaf, seen.Certificates, target.Host, now, lists);
        var problems = verdict.Problems.ToList();
        // Angeboten waren alle Versionen. Einigt man sich auf eine alte, kann der Server keine neuere.
        if (OldVersions.Contains(seen.Version))
            problems.Insert(problems.IndexOf(Codes.ExpiresSoon) is >= 0 and var soon ? soon : problems.Count, Codes.OldTlsOnly);
        return new CheckResult(
            Codes.StatusOf(problems), problems, target.Host, target.Port, connection.Ip.ToString(), AddressesOf(connection),
            seen.Version, seen.Cipher, CertificateReader.NamesOf(leaf), leaf.NotBefore.ToUniversalTime(), leaf.NotAfter.ToUniversalTime(),
            Chains.DaysLeft(leaf, now), CertificateReader.IssuerOf(leaf), verdict.MissingIntermediate, verdict.ChainError,
            [.. seen.Certificates.Select(CertificateReader.Read)], verdict.Chain, ListDate, now);
    }

    private async Task<Handshake> ShakeHandsWithOldServerAsync(TargetAddress target, Connection connection, CancellationToken ct)
    {
        try
        {
            var answer = await Deadline.RunAsync(
                token => LegacyTls.HandshakeAsync(connection.Stream, NameFor(target), LegacyTls.AllVersions, untilCertificate: true, token),
                HandshakeLimit, time, ct);
            if (answer.Certificates.Count == 0)
                throw new UnreachableException(answer.Failure is Codes.NoTls ? Codes.NoTls : Codes.HandshakeFailed);
            return new Handshake(
                answer.Version, answer.Cipher, [.. answer.Certificates.Select(X509CertificateLoader.LoadCertificate)]);
        }
        catch (TimeoutException)
        {
            throw new UnreachableException(Codes.Timeout);
        }
        catch (CryptographicException)
        {
            // Was der Server als Zertifikat schickt, ist keins.
            throw new UnreachableException(Codes.HandshakeFailed);
        }
    }

    /// <returns>null, wenn es mit .NET nicht geht. Woran es lag, verrät sein Fehler nicht.</returns>
    private async Task<Handshake?> ShakeHandsAsync(TargetAddress target, Connection connection, CancellationToken ct)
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
        catch (Exception ex) when (ex is AuthenticationException or IOException or CryptographicException)
        {
            return null;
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
