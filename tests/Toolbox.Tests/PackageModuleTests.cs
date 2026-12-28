using System.IO.Compression;
using System.Net;

namespace Toolbox.Tests;

/// <summary>Ein Modul als fertiges Paket: im eigenen Prozess, durch den ganzen Kern, und was darin steckt.</summary>
public sealed class PackageModuleTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Snippets_runs_in_its_own_process()
    {
        using var factory = new ToolboxFactory(["snippets"]) { RealProcesses = true };
        var client = await factory.CreateTokenClient("anna", "snippets");
        var text = "\uFEFFGrüße 👋\r\nvor\0nach"u8.ToArray();

        var created = await client.PostAsync("/api/snippets", new ByteArrayContent(text)
        {
            Headers = { ContentType = new("text/plain") },
        }, Ct);

        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        Assert.Equal(text, await client.GetByteArrayAsync("/api/snippets/latest/raw", Ct));
        Assert.True(factory.ModuleIsRunning("snippets"));
        Assert.True(File.Exists(Path.Combine(factory.ModulesDirectory, "snippets", "data", "module.db")));
        Assert.Empty(await TestToolbox.Query(Path.Combine(factory.DataDirectory, "toolbox.db"),
            "SELECT name FROM sqlite_master WHERE name LIKE 'snippets%'"));
    }

    /// <summary>Ein Paket für alle Architekturen im Katalog. Mit den Bibliotheken für Windows, macOS und Telefone wäre es siebenmal so groß.</summary>
    [Fact]
    public void Package_contains_only_linux_libraries()
    {
        var built = Path.Combine(AppContext.BaseDirectory, "package-modules", "snippets");
        var expected = Directory.GetFiles(built, "*", SearchOption.AllDirectories)
            .Select(file => Path.GetRelativePath(built, file).Replace('\\', '/'))
            .Where(file => !file.StartsWith("runtimes/", StringComparison.Ordinal))
            .Append("runtimes/linux-arm64/native/libe_sqlite3.so")
            .Append("runtimes/linux-x64/native/libe_sqlite3.so");

        using var package = ZipFile.OpenRead(Path.Combine(AppContext.BaseDirectory, "packed", $"snippets-{PackageModules.Version("snippets")}.zip"));

        Assert.Equal(expected.Order(StringComparer.Ordinal),
            package.Entries.Select(entry => entry.FullName).Where(name => !name.EndsWith('/')).Order(StringComparer.Ordinal));
    }
}
