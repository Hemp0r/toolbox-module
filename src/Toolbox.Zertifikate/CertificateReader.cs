using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Toolbox.Zertifikate;

/// <summary>Macht aus fremden Zertifikaten lesbare Angaben. Was darin kaputt ist, fehlt dann eben.</summary>
internal static class CertificateReader
{
    private const string Organization = "2.5.4.10";

    private static readonly Dictionary<string, string> Usages = new()
    {
        ["1.3.6.1.5.5.7.3.1"] = "serverAuth", ["1.3.6.1.5.5.7.3.2"] = "clientAuth", ["1.3.6.1.5.5.7.3.3"] = "codeSigning",
        ["1.3.6.1.5.5.7.3.4"] = "emailProtection", ["1.3.6.1.5.5.7.3.8"] = "timeStamping", ["1.3.6.1.5.5.7.3.9"] = "OCSPSigning",
    };

    public static CertificateInfo Read(X509Certificate2 certificate) => new(
        certificate.Subject, certificate.Issuer, certificate.NotBefore.ToUniversalTime(), certificate.NotAfter.ToUniversalTime(),
        certificate.SerialNumber, KeyOf(certificate), certificate.SignatureAlgorithm.FriendlyName ?? certificate.SignatureAlgorithm.Value ?? "",
        certificate.GetCertHashString(HashAlgorithmName.SHA256), certificate.GetCertHashString(HashAlgorithmName.SHA1),
        Try<string[]>(() => [.. certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().SelectMany(e => e.EnhancedKeyUsages.Cast<Oid>())
            .Select(o => Usages.GetValueOrDefault(o.Value ?? "") ?? o.Value ?? "")]) ?? [],
        certificate.ExportCertificatePem());

    /// <summary>Alle Namen und IP-Adressen, für die es gilt.</summary>
    public static IReadOnlyList<string> NamesOf(X509Certificate2 certificate)
        => Try<string[]>(() => [.. certificate.Extensions.OfType<X509SubjectAlternativeNameExtension>()
            .SelectMany(e => e.EnumerateDnsNames().Concat(e.EnumerateIPAddresses().Select(ip => ip.ToString())))]) ?? [];

    /// <summary>Die Firma, die es ausgestellt hat, sonst der Name des Ausstellers.</summary>
    public static string IssuerOf(X509Certificate2 certificate)
        => Try(() => certificate.IssuerName.EnumerateRelativeDistinguishedNames()
                .FirstOrDefault(part => !part.HasMultipleElements && part.GetSingleElementType().Value == Organization)?.GetSingleElementValue())
            is { Length: > 0 } company ? company
            : certificate.GetNameInfo(X509NameType.SimpleName, forIssuer: true) is { Length: > 0 } name ? name : certificate.Issuer;

    private static string KeyOf(X509Certificate2 certificate)
    {
        using var rsa = Try(certificate.GetRSAPublicKey);
        using var ec = Try(certificate.GetECDsaPublicKey);
        return rsa is not null ? $"RSA {rsa.KeySize}" : ec is not null ? $"EC {ec.KeySize}"
            : certificate.PublicKey.Oid.FriendlyName ?? certificate.PublicKey.Oid.Value ?? "";
    }

    private static TResult? Try<TResult>(Func<TResult?> read) where TResult : class
    {
        try
        {
            return read();
        }
        catch (Exception ex) when (ex is CryptographicException or NotSupportedException or PlatformNotSupportedException)
        {
            return null;
        }
    }
}
