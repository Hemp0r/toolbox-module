using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using Toolbox.Abstractions;

namespace Toolbox.Zertifikate;

/// <summary>Wohin eine Prüfung geht.</summary>
/// <param name="Host">Klein, in Punycode, ohne Punkt am Ende. Eine IPv6-Adresse steht ohne Klammern da.</param>
/// <param name="Ip">Dorthin statt zu der Adresse, die der Name ergibt. Nach dem Zertifikat fragt das Modul trotzdem mit dem Namen.</param>
internal sealed partial record TargetAddress(string Host, int Port, IPAddress? Ip)
{
    private const int DefaultPort = 443;
    private const int MaxHostLength = 253;

    /// <summary>Dann gibt es keinen Namen, den der Server erfahren könnte.</summary>
    public bool IsIp => IPAddress.TryParse(Host, out _);

    /// <summary>Lehnt mit <see cref="RejectedException"/> ab. Die Meldung wiederholt die Eingabe nie, darin kann ein Passwort stehen.</summary>
    public static TargetAddress Parse(string? address, string? ip)
    {
        var rest = address?.Trim() ?? "";
        if (rest.Length == 0)
            throw Refused(T($"Enter an address."));
        if (rest.IndexOf("://", StringComparison.Ordinal) is >= 0 and var scheme)
        {
            if (!rest[..scheme].Equals("https", StringComparison.OrdinalIgnoreCase))
                throw Refused(T($"Only https addresses can be checked."));
            rest = rest[(scheme + 3)..];
        }
        // Wie im Browser: Pfad und Abfrage zählen nicht, "\" gilt als "/".
        if (rest.IndexOfAny(['/', '\\', '?', '#']) is >= 0 and var end)
            rest = rest[..end];
        if (rest.Contains('@'))
            throw Refused(T($"Leave out user name and password."));

        var (host, port) = Split(rest);
        return new TargetAddress(ReadHost(host), ReadPort(port), ReadIp(ip));
    }

    private static (string Host, string? Port) Split(string text)
    {
        if (text.StartsWith('['))
        {
            var close = text.IndexOf(']');
            if (close < 0 || Strict(text[1..close]) is not { AddressFamily: AddressFamily.InterNetworkV6 })
                throw Invalid();
            var after = text[(close + 1)..];
            return after.Length == 0 ? (text[1..close], null)
                : after[0] == ':' ? (text[1..close], after[1..])
                : throw Invalid();
        }
        var colon = text.IndexOf(':');
        // Mehrere Doppelpunkte ohne Klammern: eine IPv6-Adresse ohne Port.
        return colon < 0 || text.IndexOf(':', colon + 1) >= 0 ? (text, null) : (text[..colon], text[(colon + 1)..]);
    }

    private static int ReadPort(string? text)
        => text is null ? DefaultPort
            : int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var port) && port is >= 1 and <= 65535 ? port
            : throw Refused(T($"The port must be a number from 1 to 65535."));

    private static string ReadHost(string text)
    {
        if (IPAddress.TryParse(text, out _))
            return Strict(text)?.ToString() ?? throw Invalid();
        string host;
        try
        {
            host = new IdnMapping().GetAscii(text).ToLowerInvariant();
        }
        catch (ArgumentException)
        {
            throw Invalid();
        }
        if (host.EndsWith('.'))
            host = host[..^1];
        return host.Length <= MaxHostLength && Name().IsMatch(host) ? host : throw Invalid();
    }

    private static IPAddress? ReadIp(string? text)
        => string.IsNullOrWhiteSpace(text) ? null
            : Strict(text.Trim()) ?? throw new RejectedException(T($"This is not a valid IP address."), field: "ip");

    /// <summary>.NET liest auch "1" und "0x7f.1" als IPv4 und führende Nullen als Oktalzahl. Das meint hier niemand.</summary>
    private static IPAddress? Strict(string text)
        => IPAddress.TryParse(text, out var ip) && !text.Contains('%') && !text.Contains('[')
            && (ip.AddressFamily == AddressFamily.InterNetworkV6 || ip.ToString() == text) ? ip : null;

    private static RejectedException Invalid() => Refused(T($"This is not a valid address."));

    private static RejectedException Refused(Toolbox.Texts.Text text) => new(text, field: "address");

    // Unterstriche sind in Namen von Hosts nicht vorgesehen, in Heimnetzen aber verbreitet.
    [GeneratedRegex(@"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*\z")]
    private static partial Regex Name();
}
