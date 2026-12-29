using System.Net;
using Toolbox.Abstractions;
using Toolbox.Zertifikate;

namespace Toolbox.Tests;

/// <summary>Was das Modul "zertifikate" als Adresse annimmt.</summary>
public sealed class ZertifikateAdresseTests
{
    private const string Invalid = "This is not a valid address.";
    private const string WrongPort = "The port must be a number from 1 to 65535.";
    private const string OnlyHttps = "Only https addresses can be checked.";

    [Theory]
    [InlineData("https://nas.example.com/pfad?x=1", "nas.example.com", 443)]
    [InlineData(" NAS.example.com. ", "nas.example.com", 443)]
    [InlineData("nas:8443", "nas", 8443)]
    [InlineData("mein_nas", "mein_nas", 443)]
    [InlineData("HTTPS://nas.example.com:8443/", "nas.example.com", 8443)]
    [InlineData("nas.example.com?a@b:c", "nas.example.com", 443)]
    [InlineData("192.168.1.20:5001", "192.168.1.20", 5001)]
    [InlineData("[fd00::20]:8443", "fd00::20", 8443)]
    [InlineData("https://[FD00:0::20]/", "fd00::20", 443)]
    [InlineData("fd00::20", "fd00::20", 443)]
    public void Address_is_understood(string input, string host, int port)
    {
        var target = TargetAddress.Parse(input, null);

        Assert.Equal((host, port, (IPAddress?)null), (target.Host, target.Port, target.Ip));
        Assert.Equal(IPAddress.TryParse(host, out _), target.IsIp);
    }

    [Theory]
    [InlineData("bücher.example", "xn--bcher-kva.example")]
    [InlineData("https://BÜCHER.example/", "xn--bcher-kva.example")]
    public void Umlauts_are_sent_as_punycode(string input, string host) => Assert.Equal(host, TargetAddress.Parse(input, "").Host);

    [Theory]
    [InlineData("10.0.0.5", "10.0.0.5")]
    [InlineData(" fd00::1 ", "fd00::1")]
    public void Other_ip_is_taken_over(string ip, string expected)
        => Assert.Equal(IPAddress.Parse(expected), TargetAddress.Parse("nas", ip).Ip);

    [Theory]
    [InlineData(null, "Enter an address.")]
    [InlineData("  ", "Enter an address.")]
    [InlineData("https://", Invalid)]
    [InlineData("http://nas", OnlyHttps)]
    [InlineData("ftp://nas", OnlyHttps)]
    [InlineData("nas:0", WrongPort)]
    [InlineData("nas:70000", WrongPort)]
    [InlineData("nas:abc", WrongPort)]
    [InlineData("nas:", WrongPort)]
    [InlineData("nas:+443", WrongPort)]
    [InlineData("[fd00::20]8443", Invalid)]
    [InlineData("[nas]", Invalid)]
    [InlineData("fe80::1%en0", Invalid)]
    [InlineData("a b", Invalid)]
    [InlineData("a\tb", Invalid)]
    [InlineData("nas_!", Invalid)]
    [InlineData("a..b", Invalid)]
    [InlineData("-nas", Invalid)]
    [InlineData("0x7f.1", Invalid)]
    [InlineData("2130706433", Invalid)]
    [InlineData("192.168.001.020", Invalid)]
    public void Wrong_input_is_named(string? input, string message)
    {
        var refused = Assert.Throws<RejectedException>(() => TargetAddress.Parse(input, null));

        Assert.Equal((message, "address", 400), (refused.Message, refused.Field, refused.Status));
    }

    [Fact]
    public void Too_long_names_are_refused()
    {
        var label = new string('a', 63);
        var longest = $"{label}.{label}.{label}.{new string('a', 61)}";

        Assert.Equal(253, TargetAddress.Parse(longest, null).Host.Length);
        Assert.Equal(Invalid, Assert.Throws<RejectedException>(() => TargetAddress.Parse(longest + "a", null)).Message);
        Assert.Equal(Invalid, Assert.Throws<RejectedException>(() => TargetAddress.Parse(label + "a", null)).Message);
    }

    [Theory]
    [InlineData("nas")]
    [InlineData("1")]
    [InlineData("10.0.0.5:443")]
    public void Wrong_ip_is_named(string ip)
    {
        var refused = Assert.Throws<RejectedException>(() => TargetAddress.Parse("nas", ip));

        Assert.Equal(("This is not a valid IP address.", "ip"), (refused.Message, refused.Field));
    }

    [Theory]
    [InlineData("https://anna:geheim@nas.test")]
    [InlineData("anna:geheim@nas.test")]
    public void Credentials_are_refused_and_not_repeated(string input)
    {
        var refused = Assert.Throws<RejectedException>(() => TargetAddress.Parse(input, null));

        Assert.Equal("Leave out user name and password.", refused.Message);
    }
}
