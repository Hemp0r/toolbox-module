namespace Toolbox.Zertifikate;

/// <param name="Ip">Dorthin statt zu der Adresse, die der Name ergibt.</param>
public sealed record CheckRequest(string? Address, string? Ip);

/// <summary>Seite, Skripte und KI-Agenten bekommen dasselbe. Feldnamen und Kennungen ändern sich nicht mehr, neue dürfen dazukommen.</summary>
/// <param name="Status">Aus <see cref="Statuses"/>.</param>
/// <param name="Problems">Aus <see cref="Codes"/>, das schwerste zuerst.</param>
/// <param name="Addresses">Was der Name ergab.</param>
/// <param name="ChainError">Was .NET an der Kette bemängelt, mit dem Namen des Zertifikats: "NotTimeValid: Example CA".</param>
/// <param name="Sent">Was der Server geschickt hat, sein eigenes zuerst.</param>
/// <param name="Chain">Namen vom Zertifikat des Servers bis zur Wurzel, so weit bekannt.</param>
public sealed record CheckResult(
    string Status, IReadOnlyList<string> Problems, string Host, int Port, string? Ip, IReadOnlyList<string> Addresses,
    string? Tls, string? Cipher, IReadOnlyList<string> Names, DateTime? NotBefore, DateTime? NotAfter, int? DaysLeft,
    string? Issuer, string? MissingIntermediate, string? ChainError, IReadOnlyList<CertificateInfo> Sent, IReadOnlyList<string> Chain,
    string CaListDate, DateTime CheckedAt);

public sealed record CertificateInfo(
    string Subject, string Issuer, DateTime NotBefore, DateTime NotAfter, string SerialNumber, string Key, string Signature,
    string Sha256, string Sha1, IReadOnlyList<string> Usages, string? Pem);

internal static class Statuses
{
    public const string Ok = "ok";
    public const string Warning = "warning";
    public const string Error = "error";

    /// <summary>Es kam gar kein Zertifikat an.</summary>
    public const string Unreachable = "unreachable";
}

internal static class Codes
{
    public const string Expired = "expired";
    public const string NotYetValid = "not_yet_valid";
    public const string NameMismatch = "name_mismatch";
    public const string ChainInvalid = "chain_invalid";
    public const string SelfSigned = "self_signed";
    public const string UnknownIssuer = "unknown_issuer";
    public const string IntermediateMissing = "intermediate_missing";
    public const string ExpiresSoon = "expires_soon";

    public const string DnsFailed = "dns_failed";
    public const string Refused = "refused";
    public const string Timeout = "timeout";
    public const string NoTls = "no_tls";

    private static readonly string[] Errors = [Expired, NotYetValid, NameMismatch, ChainInvalid];

    public static string StatusOf(IReadOnlyList<string> problems)
        => problems.Count == 0 ? Statuses.Ok : problems.Any(Errors.Contains) ? Statuses.Error : Statuses.Warning;
}

/// <summary>Bis zu einem Zertifikat kam es nicht. Warum, sagt eine der Kennungen.</summary>
internal sealed class UnreachableException(string code) : Exception(code)
{
    public string Code { get; } = code;
}
