using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Toolbox.Tests;

/// <summary>Eine eigene CA mit Zwischenzertifikat. Die Zeiten zählen ab der Testuhr.</summary>
internal sealed class TestCa
{
    public const string Company = "Test Company";
    public const string IntermediateName = "Test Intermediate";

    // Ein Schlüssel für alle: Neue zu würfeln dauert, und worauf es ankommt, sind Namen und Zeiten.
    private static readonly RSA Key = RSA.Create(2048);

    private readonly DateTimeOffset _now;

    /// <param name="root">CAs mit gleichem Namen sind dieselbe, denn der Schlüssel ist es auch.</param>
    public TestCa(DateTimeOffset now, string root = "Test Root")
    {
        _now = now;
        Root = Issue($"CN={root}", null, now.AddYears(-2), now.AddYears(5), ca: true);
        Intermediate = Issue($"CN={IntermediateName}, O={Company}", Root, now.AddYears(-1), now.AddYears(2), ca: true);
        ExpiredIntermediate = Issue($"CN={IntermediateName}, O={Company}", Root, now.AddYears(-1), now.AddDays(-1), ca: true);
    }

    public X509Certificate2 Root { get; }

    public X509Certificate2 Intermediate { get; }

    public X509Certificate2 ExpiredIntermediate { get; }

    /// <summary>Der Schlüssel jedes Zertifikats von hier.</summary>
    public static byte[] PrivateKey => Key.ExportPkcs8PrivateKey();

    /// <summary>Ein Zertifikat vom Zwischenzertifikat, gültig ab gestern.</summary>
    /// <param name="valid">Ab jetzt, negativ: seitdem abgelaufen.</param>
    public X509Certificate2 Leaf(TimeSpan valid, params string[] names)
        => Issue("CN=Server", Intermediate, _now.AddDays(valid < TimeSpan.Zero ? -90 : -1), _now + valid, ca: false, names);

    public X509Certificate2 FutureLeaf(params string[] names)
        => Issue("CN=Server", Intermediate, _now.AddDays(2), _now.AddDays(60), ca: false, names);

    public X509Certificate2 SelfSigned(params string[] names)
        => Issue("CN=Router", null, _now.AddDays(-1), _now.AddDays(60), ca: false, names);

    private static X509Certificate2 Issue(
        string subject, X509Certificate2? issuer, DateTimeOffset from, DateTimeOffset to, bool ca, params string[] names)
    {
        var request = new CertificateRequest(subject, Key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(ca, false, 0, critical: true));
        if (!ca)
        {
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], critical: false));
            var alternative = new SubjectAlternativeNameBuilder();
            foreach (var name in names)
                if (IPAddress.TryParse(name, out var ip))
                    alternative.AddIpAddress(ip);
                else
                    alternative.AddDnsName(name);
            if (names.Length > 0)
                request.CertificateExtensions.Add(alternative.Build());
        }
        var signer = X509SignatureGenerator.CreateForRSA(Key, RSASignaturePadding.Pkcs1);
        return request.Create(issuer?.SubjectName ?? request.SubjectName, signer, from, to, RandomNumberGenerator.GetBytes(8));
    }
}
