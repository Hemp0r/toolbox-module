using System.Collections.Concurrent;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace Toolbox.Zertifikate;

/// <summary>
/// Die mitgelieferten CAs. Sie gelten statt derer des Systems, damit das Ergebnis überall gleich ist. Neue holt
/// listen/aktualisieren.py.
/// </summary>
internal static class CaLists
{
    public const string Roots = "roots";

    /// <summary>Zwischenzertifikate, die ein Server mitschicken müsste.</summary>
    public const string Intermediates = "intermediates";

    private static readonly ConcurrentDictionary<string, Lazy<X509Certificate2Collection>> Loaded = new();

    /// <summary>Von wann die Listen sind.</summary>
    public static DateOnly Date { get; } = ReadDate();

    /// <summary>Liest jede Liste nur einmal und erst, wenn sie jemand braucht. Die Zertifikate gehören allen: nicht freigeben.</summary>
    public static X509Certificate2Collection Load(string name)
        => Loaded.GetOrAdd(name, static key => new Lazy<X509Certificate2Collection>(() =>
        {
            using var reader = new StreamReader(Open(key switch
            {
                Roots => "wurzeln.pem",
                Intermediates => "zwischen.pem",
                _ => throw new ArgumentOutOfRangeException(nameof(name), key, null),
            }));
            var all = new X509Certificate2Collection();
            all.ImportFromPem(reader.ReadToEnd());
            return all;
        })).Value;

    private static DateOnly ReadDate()
    {
        using var state = JsonDocument.Parse(Open("stand.json"));
        return DateOnly.ParseExact(state.RootElement.GetProperty("date").GetString()!, "yyyy-MM-dd");
    }

    private static Stream Open(string file) => typeof(CaLists).Assembly.GetManifestResourceStream(file)!;
}
