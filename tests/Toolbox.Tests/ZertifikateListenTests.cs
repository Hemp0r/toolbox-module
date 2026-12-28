using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace Toolbox.Tests;

/// <summary>Die mitgelieferten CA-Listen des Moduls "zertifikate", so wie sie im Repository liegen.</summary>
public sealed class ZertifikateListenTests
{
    private static string Read(string name)
    {
        var folder = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(folder, "Toolbox.slnx")))
            folder = Path.GetDirectoryName(folder)!;
        return Path.Combine(folder, "src", "Toolbox.Zertifikate", "listen", name);
    }

    private static X509Certificate2Collection Load(string name)
    {
        var all = new X509Certificate2Collection();
        all.ImportFromPem(File.ReadAllText(Read(name)));
        return all;
    }

    [Fact]
    public void Lists_match_their_checksums()
    {
        using var state = JsonDocument.Parse(File.ReadAllText(Read("stand.json")));

        Assert.True(DateOnly.TryParseExact(state.RootElement.GetProperty("date").GetString(), "yyyy-MM-dd", out _));
        var sums = state.RootElement.GetProperty("sha256").EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetString());
        Assert.Equal(["wurzeln.pem", "zwischen.pem"], sums.Keys.Order());
        Assert.All(sums, sum => Assert.Equal(sum.Value, Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(Read(sum.Key))))));
    }

    [Fact]
    public void Lists_are_complete()
    {
        var intermediates = Load("zwischen.pem");

        Assert.InRange(Load("wurzeln.pem").Count, 100, 1000);
        Assert.InRange(intermediates.Count, 1500, 10_000);
        // Let's Encrypt fehlt in der Liste von Mozilla und kommt deshalb aus eigener Quelle dazu.
        var names = intermediates.Select(c => c.GetNameInfo(X509NameType.SimpleName, forIssuer: false)).ToHashSet();
        Assert.Subset(names, new HashSet<string> { "YR2", "YE1", "Root YR", "Root YE" });
    }
}
