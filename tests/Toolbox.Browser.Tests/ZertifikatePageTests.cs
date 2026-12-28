using System.Net;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Playwright;
using Org.BouncyCastle.Tls;
using Toolbox.Tests;

namespace Toolbox.Browser.Tests;

/// <summary>Die Seite des Moduls "zertifikate", mit seiner echten API und Servern auf diesem Rechner.</summary>
public sealed class ZertifikatePageTests(Browsers browsers) : ModulePageTest(browsers, "zertifikate")
{
    private const string Host = "nas.test";

    private TestCa? _ca;

    private TestCa Ca => _ca ??= new TestCa(Toolbox.Clock.GetUtcNow());

    private protected override ToolboxFactory CreateToolbox() => new(["zertifikate"])
    {
        Packages = ["probe"],
        Mcp = false,
        ReplaceModuleServices = services =>
        {
            services.AddKeyedSingleton<Func<string, CancellationToken, Task<IPAddress[]>>>(
                "zertifikate", (_, _) => (name, _) => Task.FromResult<IPAddress[]>(name.StartsWith("unknown") ? [] : [IPAddress.Loopback]));
            services.AddKeyedSingleton<Func<string, X509Certificate2Collection>>(
                "zertifikate", (_, _) => name => name == "roots" ? [Ca.Root] : [Ca.Intermediate]);
        },
    };

    private TlsTestServer Server(double days = 60, ProtocolVersion[]? versions = null, params string[] names)
        => new(Ca.Leaf(TimeSpan.FromDays(days) + TimeSpan.FromHours(1), names is [] ? [Host] : names), [Ca.Intermediate], versions);

    private async Task<IFrame> OpenPageAsync(string browser, int width = 1280)
    {
        var page = await OpenAsync(browser, "/m/zertifikate", width);
        var iframe = await page.WaitForSelectorAsync("iframe[title=Zertifikate]");
        var frame = (await iframe!.ContentFrameAsync())!;
        await frame.WaitForSelectorAsync("h1");
        return frame;
    }

    private static ILocator Address(IFrame frame) => frame.GetByLabel("Adresse", new() { Exact = true });

    private static ILocator Button(IFrame frame, string name) => frame.GetByRole(AriaRole.Button, new() { Name = name, Exact = true });

    private static async Task CheckAsync(IFrame frame, string address)
    {
        await Address(frame).FillAsync(address);
        await Button(frame, "Prüfen").ClickAsync();
    }

    private static Task SeesAsync(IFrame frame, string text) => frame.GetByText(text, new() { Exact = true }).WaitForAsync();

    private static Task<string> ResultAsync(IFrame frame) => frame.Locator("#ergebnis").InnerTextAsync();

    private IEnumerable<string> VersionRequests => Requests.Where(r => r.Contains("/api/zertifikate/versions", StringComparison.Ordinal));

    [Theory, InBoth]
    public async Task Good_certificate_is_explained(string browser)
    {
        using var server = Server(names: [Host, "*.home.test"]);
        var frame = await OpenPageAsync(browser);

        await CheckAsync(frame, $"https://{Host}:{server.Port}/pfad");

        await SeesAsync(frame, "Gültig, noch 60 Tage.");
        var result = await ResultAsync(frame);
        Assert.Contains($"{Host}, *.home.test", result);
        Assert.Contains(TestCa.Company, result);
        Assert.Contains($"Server → {TestCa.IntermediateName} → Test Root", result);
        Assert.Matches($@"TLS 1\.[23], 127\.0\.0\.1:{server.Port}", result);
        Assert.Matches(@"Der Widerruf wird nicht geprüft\. CA-Listen vom \d", result);
    }

    [Theory, InBoth]
    public async Task Problems_are_named_and_details_stay(string browser)
    {
        using var server = Server(-3, names: "other.test");
        var frame = await OpenPageAsync(browser);

        await CheckAsync(frame, $"{Host}:{server.Port}");

        await SeesAsync(frame, $"Gilt nicht für {Host}, sondern für: other.test");
        Assert.Contains("Abgelaufen seit dem ", await ResultAsync(frame));
        Assert.DoesNotContain("Gültig, noch", await ResultAsync(frame));
        await frame.GetByText("Technische Details", new() { Exact = true }).ClickAsync();
        var details = await ResultAsync(frame);
        Assert.Matches("[0-9A-F]{64}", details);
        Assert.Contains("RSA 2048", details);
        Assert.Equal(2, await Button(frame, "PEM kopieren").CountAsync());
    }

    [Theory, InBoth]
    public async Task Versions_come_only_on_request(string browser)
    {
        using var server = Server();
        using var modern = Server(versions: [ProtocolVersion.TLSv12]);
        var frame = await OpenPageAsync(browser);
        await CheckAsync(frame, $"{Host}:{server.Port}");
        await SeesAsync(frame, "Gültig, noch 60 Tage.");
        Assert.Empty(VersionRequests);

        await Button(frame, "Versionen prüfen").ClickAsync();
        await frame.Locator(".liste > li").Nth(3).WaitForAsync();

        Assert.Equal(["TLS 1.3 angeboten", "TLS 1.2 angeboten", "TLS 1.1 angeboten, veraltet", "TLS 1.0 angeboten, veraltet"], await RowsAsync(frame));

        // Zu einer neuen Prüfung gehören sie nicht mehr.
        await CheckAsync(frame, $"{Host}:{modern.Port}");
        await frame.GetByText($":{modern.Port}").First.WaitForAsync();
        Assert.Equal(0, await frame.Locator(".liste > li").CountAsync());
        Assert.Single(VersionRequests);
        await Button(frame, "Versionen prüfen").ClickAsync();
        await frame.Locator(".liste > li").Nth(3).WaitForAsync();
        Assert.Equal(["TLS 1.3 nicht angeboten", "TLS 1.2 angeboten", "TLS 1.1 nicht angeboten", "TLS 1.0 nicht angeboten"], await RowsAsync(frame));
    }

    /// <summary>„Nicht angeboten“ darf nur dastehen, wenn der Server es gesagt hat.</summary>
    [Fact]
    public async Task Undecided_versions_are_not_called_missing()
    {
        using var server = Server();
        Intercept = (http, next) => http.Request.Path.Value!.EndsWith("versions")
            ? http.Response.WriteAsJsonAsync(new
            {
                status = "unreachable", problems = new[] { "handshake_failed" }, host = Host, port = server.Port,
                versions = new[] { new { version = "1.3", offered = "unknown" }, new { version = "1.0", offered = "something_new" } },
            })
            : next();
        var frame = await OpenPageAsync(Browsers.Chromium);
        await CheckAsync(frame, $"{Host}:{server.Port}");
        await Button(frame, "Versionen prüfen").ClickAsync();

        await SeesAsync(frame, "Der TLS-Aufbau ist gescheitert.");
        Assert.Equal(["TLS 1.3 nicht feststellbar", "TLS 1.0 nicht feststellbar"], await RowsAsync(frame));
    }

    [Theory, InBoth]
    public async Task Only_the_latest_answer_is_shown(string browser)
    {
        using var slow = Server(30);
        using var fast = Server(60);
        var release = new TaskCompletionSource();
        var waiting = new TaskCompletionSource();
        var first = true;
        Intercept = async (_, next) =>
        {
            if (first)
            {
                first = false;
                waiting.SetResult();
                await release.Task;
            }
            await next();
        };
        var frame = await OpenPageAsync(browser);

        await CheckAsync(frame, $"{Host}:{slow.Port}");
        await waiting.Task.WaitAsync(TimeSpan.FromSeconds(15), Ct);
        await CheckAsync(frame, $"{Host}:{fast.Port}");
        await SeesAsync(frame, "Gültig, noch 60 Tage.");
        release.SetResult();
        await Task.Delay(500, Ct);

        Assert.DoesNotContain("noch 30 Tage", await ResultAsync(frame));
        Assert.Contains("noch 60 Tage", await ResultAsync(frame));
    }

    [Theory, InBoth]
    public async Task Works_with_the_keyboard_on_390_pixels(string browser)
    {
        var names = Enumerable.Range(1, 12).Select(i => $"a-rather-long-name-without-any-break-{i}.home.test").Prepend(Host).ToArray();
        using var server = Server(names: names);
        var frame = await OpenPageAsync(browser, 390);

        await Address(frame).FocusAsync();
        await frame.Page.Keyboard.TypeAsync($"{Host}:{server.Port}");
        await frame.Page.Keyboard.PressAsync("Enter");
        await SeesAsync(frame, "Gültig, noch 60 Tage.");

        await HeardAsync(frame.Page, "Gültig, noch 60 Tage.");
        Assert.Equal("address", await FocusAsync(frame));
        await frame.GetByText("Technische Details", new() { Exact = true }).PressAsync("Enter");
        await Button(frame, "Versionen prüfen").PressAsync("Enter");
        await frame.Locator(".liste > li").Nth(3).WaitForAsync();
        Assert.Equal("Versionen prüfen", await FocusAsync(frame));
        Assert.Equal(0, await frame.EvaluateAsync<int>("() => document.documentElement.scrollWidth - document.documentElement.clientWidth"));
    }

    [Theory, InBoth]
    public async Task Failures_are_explained(string browser)
    {
        using var http = TlsTestServer.Http();
        var frame = await OpenPageAsync(browser);

        await CheckAsync(frame, "");
        await SeesAsync(frame, "Gib eine Adresse ein.");
        await CheckAsync(frame, "http://nas.test");
        await SeesAsync(frame, "Prüfen lassen sich nur https-Adressen.");
        await CheckAsync(frame, "unknown.test");
        await SeesAsync(frame, "Der Name wurde nicht gefunden.");
        await CheckAsync(frame, $"{Host}:{http.Port}");
        await SeesAsync(frame, "Dort antwortet kein TLS. Stimmt der Port?");
        Assert.False(await Button(frame, "Versionen prüfen").IsVisibleAsync());
    }

    /// <summary>Zugeklappt sieht der Nutzer die andere IP nicht mehr, dann soll sie auch nicht wirken.</summary>
    [Fact]
    public async Task Other_ip_counts_only_while_it_is_visible()
    {
        using var server = Server();
        var frame = await OpenPageAsync(Browsers.Chromium);
        var other = frame.GetByText("Mit anderer IP-Adresse verbinden", new() { Exact = true });
        await other.ClickAsync();
        await frame.GetByLabel("IP-Adresse", new() { Exact = true }).FillAsync("127.0.0.1");

        await CheckAsync(frame, $"unknown.test:{server.Port}");
        await SeesAsync(frame, $"Gilt nicht für unknown.test, sondern für: {Host}");

        await other.ClickAsync();
        await Button(frame, "Prüfen").ClickAsync();
        await SeesAsync(frame, "Der Name wurde nicht gefunden.");
    }

    /// <summary>Eine neuere Kennung darf nie als „gültig“ erscheinen.</summary>
    [Theory]
    [InlineData("warning", "something_new", "something_new")]
    [InlineData("unreachable", "something_new", "something_new")]
    [InlineData("error", "chain_invalid", "Die Kette ist ungültig: NotTimeValid: Test")]
    [InlineData("warning", "self_signed", "Selbstsigniert. Browser warnen davor.")]
    [InlineData("warning", "unknown_issuer", "Aussteller unbekannt. Vielleicht fehlt ein Zwischenzertifikat.")]
    [InlineData("warning", "intermediate_missing", "Der Server schickt das Zwischenzertifikat „Test“ nicht mit. Manche Geräte lehnen ihn deshalb ab.")]
    [InlineData("warning", "old_tls_only", "Der Server spricht nur veraltete TLS-Versionen.")]
    [InlineData("warning", "expires_soon", "Läuft in 1 Tag ab.")]
    [InlineData("unreachable", "refused", "Der Server lehnt die Verbindung ab. Stimmt der Port?")]
    [InlineData("unreachable", "timeout", "Der Server antwortet nicht.")]
    public async Task Every_code_has_its_sentence(string status, string problem, string sentence)
    {
        Intercept = (http, _) => http.Response.WriteAsJsonAsync(new
        {
            status, problems = new[] { problem }, host = Host, port = 443, ip = "127.0.0.1", addresses = Array.Empty<string>(), names = new[] { Host },
            notBefore = "2026-01-01T00:00:00Z", notAfter = "2026-03-01T00:00:00Z", daysLeft = 1, missingIntermediate = "Test", chainError = "NotTimeValid: Test",
            sent = new[]
            {
                new
                {
                    subject = "CN=Test", issuer = "CN=Test", notBefore = "2026-01-01T00:00:00Z", notAfter = "2026-03-01T00:00:00Z", serialNumber = "01",
                    key = "RSA 2048", signature = "sha256RSA", sha256 = "AA", sha1 = "BB", usages = Array.Empty<string>(), pem = "PEM",
                },
            },
            chain = new[] { "Test" }, caListDate = "2026-12-29", checkedAt = "2026-02-01T00:00:00Z",
        });
        var frame = await OpenPageAsync(Browsers.Chromium);

        await CheckAsync(frame, Host);

        await SeesAsync(frame, sentence);
        Assert.DoesNotContain("Gültig, noch", await ResultAsync(frame));
    }

    [Fact]
    public async Task Nothing_is_kept_in_the_browser()
    {
        using var server = Server();
        var frame = await OpenPageAsync(Browsers.Chromium);
        await CheckAsync(frame, $"{Host}:{server.Port}");
        await SeesAsync(frame, "Gültig, noch 60 Tage.");

        Assert.DoesNotContain(Host, await frame.Page.EvaluateAsync<string>(
            "() => JSON.stringify([location.href, document.title, { ...localStorage }, { ...sessionStorage }, history.state])"));
    }

    private static async Task<string[]> RowsAsync(IFrame frame)
        => await frame.EvaluateAsync<string[]>("() => [...document.querySelectorAll('.liste > li')].map(row => row.textContent.replace(/[\\s⚠]+/g, ' ').trim())");
}
