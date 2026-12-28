using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Toolbox.Zertifikate;

internal sealed record ChainVerdict(
    IReadOnlyList<string> Problems, string? MissingIntermediate, string? ChainError, IReadOnlyList<string> Chain);

/// <summary>Was an einem Zertifikat und seiner Kette nicht stimmt. Ohne Netz: Nachgeladen wird nichts, der Widerruf bleibt ungeprüft.</summary>
internal static class Chains
{
    public const int SoonDays = 14;

    private const string ServerAuth = "1.3.6.1.5.5.7.3.1";

    /// <summary>Beides heißt: Der Weg führt zu keiner bekannten Wurzel.</summary>
    private const X509ChainStatusFlags Untrusted = X509ChainStatusFlags.PartialChain | X509ChainStatusFlags.UntrustedRoot;

    public static ChainVerdict Judge(
        X509Certificate2 leaf, X509Certificate2Collection sent, string host, DateTime now, Func<string, X509Certificate2Collection> lists)
    {
        var problems = new List<string>();
        if (now > leaf.NotAfter.ToUniversalTime())
            problems.Add(Codes.Expired);
        if (now < leaf.NotBefore.ToUniversalTime())
            problems.Add(Codes.NotYetValid);
        if (!Matches(leaf, host))
            problems.Add(Codes.NameMismatch);

        var roots = lists(CaLists.Roots);
        var path = Build(leaf, sent, [], roots, now);
        string? missing = null;
        if ((path.Status & Untrusted) != 0 && Build(leaf, sent, lists(CaLists.Intermediates), roots, now) is var completed
            && (completed.Status & Untrusted) == 0)
        {
            path = completed;
            // Die Wurzel muss kein Server schicken.
            missing = path.Certificates.Skip(1).SkipLast(1).FirstOrDefault(c => !sent.Contains(c)) is { } absent ? NameOf(absent) : null;
        }

        // Alles, was hier nicht einzeln behandelt ist. So wird ein unbekannter Fehler nie zu "ok".
        if (path.Error is not null)
            problems.Add(Codes.ChainInvalid);
        if ((path.Status & Untrusted) != 0)
            problems.Add(leaf.SubjectName.RawData.AsSpan().SequenceEqual(leaf.IssuerName.RawData) ? Codes.SelfSigned : Codes.UnknownIssuer);
        if (missing is not null)
            problems.Add(Codes.IntermediateMissing);
        if (DaysLeft(leaf, now) is >= 0 and < SoonDays)
            problems.Add(Codes.ExpiresSoon);
        return new ChainVerdict(problems, missing, path.Error, [.. path.Certificates.Select(NameOf)]);
    }

    /// <summary>Abgerundet; negativ, wenn es abgelaufen ist.</summary>
    public static int DaysLeft(X509Certificate2 leaf, DateTime now) => (int)Math.Floor((leaf.NotAfter.ToUniversalTime() - now).TotalDays);

    public static string NameOf(X509Certificate2 certificate)
        => certificate.GetNameInfo(X509NameType.SimpleName, forIssuer: false) is { Length: > 0 } name ? name : certificate.Subject;

    private static bool Matches(X509Certificate2 leaf, string host)
    {
        try
        {
            // Wie Browser: Der Name im "Subject" zählt nicht.
            return leaf.MatchesHostname(host, allowWildcards: true, allowCommonName: false);
        }
        catch (Exception ex) when (ex is ArgumentException or CryptographicException)
        {
            return false;
        }
    }

    private static (X509ChainStatusFlags Status, string? Error, IReadOnlyList<X509Certificate2> Certificates) Build(
        X509Certificate2 leaf, X509Certificate2Collection sent, X509Certificate2Collection more, X509Certificate2Collection roots, DateTime now)
    {
        // Nicht freigeben: Die Zertifikate der Kette werden noch gebraucht.
        var chain = new X509Chain();
        var policy = chain.ChainPolicy;
        policy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        policy.CustomTrustStore.AddRange(roots);
        policy.ExtraStore.AddRange(sent);
        policy.ExtraStore.AddRange(more);
        policy.DisableCertificateDownloads = true;
        policy.RevocationMode = X509RevocationMode.NoCheck;
        policy.VerificationTime = now.ToLocalTime();
        policy.ApplicationPolicy.Add(new Oid(ServerAuth));
        chain.Build(leaf);

        var status = X509ChainStatusFlags.NoError;
        string? error = null;
        for (var i = 0; i < chain.ChainElements.Count; i++)
        {
            foreach (var found in chain.ChainElements[i].ChainElementStatus)
            {
                status |= found.Status;
                // Abgelaufen meldet beim Zertifikat des Servers schon eine eigene Kennung.
                var known = Untrusted | (i == 0 ? X509ChainStatusFlags.NotTimeValid : 0);
                if ((found.Status & ~known) != 0)
                    error ??= $"{found.Status & ~known}: {NameOf(chain.ChainElements[i].Certificate)}";
            }
        }
        // Was nur für die Kette als Ganzes gilt.
        foreach (var found in chain.ChainStatus.Where(s => (s.Status & ~status) != 0))
        {
            status |= found.Status;
            if ((found.Status & ~Untrusted) != 0)
                error ??= $"{found.Status}: {NameOf(leaf)}";
        }
        // Ohne ein einziges Element wüsste niemand, was geprüft wurde.
        if (chain.ChainElements.Count == 0)
            error ??= $"{X509ChainStatusFlags.PartialChain}: {NameOf(leaf)}";
        return (status, error, [.. chain.ChainElements.Select(e => e.Certificate)]);
    }
}
