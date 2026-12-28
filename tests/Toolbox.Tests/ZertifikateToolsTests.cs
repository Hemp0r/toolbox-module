using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;
using Org.BouncyCastle.Tls;
using Toolbox.Host.Data;

namespace Toolbox.Tests;

/// <summary>Was KI-Agenten bekommen und wer es darf.</summary>
public sealed class ZertifikateToolsTests : IDisposable
{
    private const string Host = "nas.test";
    private const string RoleMissing = "Du brauchst dafür die Rolle „Agenten und Skripte“. Ein Admin kann sie dir geben.";

    private readonly ToolboxFactory _factory = new(["zertifikate"]);
    private readonly TestCa _ca;
    private readonly ModuleLogs _logs = new();

    public ZertifikateToolsTests()
    {
        _ca = new TestCa(_factory.Clock.GetUtcNow());
        _factory.ReplaceModuleServices = services =>
        {
            services.AddKeyedSingleton<Func<string, CancellationToken, Task<IPAddress[]>>>(
                "zertifikate", (_, _) => (name, _) => Task.FromResult<IPAddress[]>(name.StartsWith("unknown") ? [] : [IPAddress.Loopback]));
            services.AddKeyedSingleton<Func<string, X509Certificate2Collection>>(
                "zertifikate", (_, _) => name => name == "roots" ? [_ca.Root] : [_ca.Intermediate]);
            services.AddSingleton<ILoggerProvider>(_logs);
        };
    }

    public void Dispose() => _factory.Dispose();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Tool_and_route_say_the_same()
    {
        var days = TimeSpan.FromDays(60);
        // Die Testuhr steht, deshalb stimmt auch checkedAt überein.
        TlsTestServer[] servers =
        [
            new(_ca.Leaf(days, Host), [_ca.Intermediate]),
            new(_ca.Leaf(days, Host), []),
            new(_ca.Leaf(TimeSpan.FromDays(-1), "other.test"), [_ca.Intermediate]),
            new(_ca.SelfSigned(Host), []),
            new(_ca.Leaf(TimeSpan.FromDays(3), Host), [_ca.Intermediate], [ProtocolVersion.TLSv10]),
            TlsTestServer.Http(),
            TlsTestServer.HangingUp(),
        ];
        var page = await _factory.CreateSessionClient("anna");
        await using var agent = await Agent(role: true);
        foreach (var server in servers)
        {
            using (server)
            {
                foreach (var action in (string[])["check", "versions"])
                {
                    var address = $"{Host}:{server.Port}";
                    var tool = await Call(agent, action, address);
                    var route = (await (await page.PostAsJsonAsync($"/api/zertifikate/{action}", new { address }, Ct))
                        .Content.ReadFromJsonAsync<JsonNode>(Ct))!;
                    foreach (var sent in route["sent"]?.AsArray() ?? [])
                        Assert.True(sent!.AsObject().Remove("pem"));

                    Assert.NotEqual(true, tool.IsError);
                    Assert.DoesNotContain("CERTIFICATE", TextOf(tool));
                    Assert.Equal(route.ToJsonString(), JsonNode.Parse(TextOf(tool))!.ToJsonString());
                }
            }
        }
    }

    [Fact]
    public async Task Unreachable_is_a_result_for_agents()
    {
        await using var agent = await Agent(role: true);
        foreach (var action in (string[])["check", "versions"])
        {
            var answer = await Call(agent, action, "unknown.test");

            Assert.NotEqual(true, answer.IsError);
            var result = JsonNode.Parse(TextOf(answer))!;
            Assert.Equal("unreachable", result["status"]!.GetValue<string>());
            Assert.Equal("""["dns_failed"]""", result["problems"]!.ToJsonString());
        }
    }

    [Fact]
    public async Task Wrong_input_is_an_error_for_agents()
    {
        await using var agent = await Agent(role: true);

        var answer = await Call(agent, "check", "http://nas.test");

        Assert.True(answer.IsError);
        Assert.Equal("Prüfen lassen sich nur https-Adressen.", TextOf(answer));
    }

    [Fact]
    public async Task Without_the_role_agents_and_tokens_are_refused()
    {
        using var server = new TlsTestServer(_ca.Leaf(TimeSpan.FromDays(60), Host), [_ca.Intermediate]);
        await using var agent = await Agent(role: false);
        var token = await _factory.CreateTokenClient("anna", "zertifikate");
        foreach (var action in (string[])["check", "versions"])
        {
            // Auch bei falscher Eingabe, sonst verriete die Antwort mehr als nötig.
            foreach (var address in (string[])[$"{Host}:{server.Port}", "http://nas.test"])
            {
                var answer = await Call(agent, action, address);
                Assert.True(answer.IsError);
                Assert.Equal(RoleMissing, TextOf(answer));

                var response = await token.PostAsJsonAsync($"/api/zertifikate/{action}", new { address }, Ct);
                Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
                Assert.Equal(RoleMissing, (await response.Content.ReadFromJsonAsync<JsonNode>(Ct))!["detail"]!.GetValue<string>());
            }
        }
        Assert.Equal(0, server.Connections);

        await Grant();
        Assert.Equal(HttpStatusCode.OK,
            (await token.PostAsJsonAsync("/api/zertifikate/check", new { address = $"{Host}:{server.Port}" }, Ct)).StatusCode);
    }

    [Fact]
    public async Task Page_needs_no_role()
    {
        using var server = new TlsTestServer(_ca.Leaf(TimeSpan.FromDays(60), Host), [_ca.Intermediate]);
        var page = await _factory.CreateSessionClient("anna");

        foreach (var action in (string[])["check", "versions"])
            Assert.Equal(HttpStatusCode.OK,
                (await page.PostAsJsonAsync($"/api/zertifikate/{action}", new { address = $"{Host}:{server.Port}" }, Ct)).StatusCode);
    }

    [Fact]
    public async Task Language_does_not_change_the_answer()
    {
        using var server = new TlsTestServer(_ca.Leaf(TimeSpan.FromDays(-1), "other.test"), []);
        var answers = new List<string>();
        foreach (var language in (string[])["de", "en"])
        {
            var client = await _factory.CreateSessionClient("anna");
            client.DefaultRequestHeaders.AcceptLanguage.Clear();
            client.DefaultRequestHeaders.AcceptLanguage.ParseAdd(language);
            foreach (var action in (string[])["check", "versions"])
                answers.Add(await (await client.PostAsJsonAsync(
                    $"/api/zertifikate/{action}", new { address = $"{Host}:{server.Port}" }, Ct)).Content.ReadAsStringAsync(Ct));
        }

        Assert.Equal(answers[..2], answers[2..]);
    }

    [Fact]
    public async Task Descriptions_explain_every_code()
    {
        await using var agent = await Agent(role: true);
        var tools = (await agent.ListToolsAsync(cancellationToken: Ct)).ToDictionary(t => t.Name, t => t.Description);

        Assert.Equal(["zertifikate_check", "zertifikate_versions"], tools.Keys.Order());
        string[] reasons = ["ok", "unreachable", "dns_failed", "refused", "timeout", "no_tls", "handshake_failed"];
        Assert.All((string[])[.. reasons, "warning", "error", "expired", "not_yet_valid", "name_mismatch", "chain_invalid", "self_signed",
            "unknown_issuer", "intermediate_missing", "old_tls_only", "expires_soon", "Revocation"],
            code => Assert.Contains(code, tools["zertifikate_check"]));
        Assert.All((string[])[.. reasons, "warning", "old_tls_offered", "offered", "not_offered", "unknown"],
            code => Assert.Contains(code, tools["zertifikate_versions"]));
    }

    [Fact]
    public async Task Nothing_agents_ask_reaches_the_log()
    {
        await using var agent = await Agent(role: true);

        await Call(agent, "check", "unknown-geheim.test");
        await Call(agent, "check", "https://anna:geheim@nas.test");
        await agent.CallToolAsync("zertifikate_check", new Dictionary<string, object?> { ["adress"] = "geheim.test" }, cancellationToken: Ct);

        // Den falschen Aufruf meldet das Modul. Das zeigt, dass der Test sein Log wirklich mitliest.
        Assert.Contains(_logs.Messages, message => message.Contains("zertifikate_check"));
        Assert.DoesNotContain(_factory.LogMessages.Concat(_logs.Messages), message => message.Contains("geheim"));
    }

    private async Task<McpClient> Agent(bool role)
    {
        var agent = await _factory.CreateMcpClient("anna", "zertifikate", write: false);
        if (role)
            await Grant();
        return agent;
    }

    private async Task Grant()
    {
        var id = await _factory.UserId("anna");
        await _factory.WithDatabase(async db =>
        {
            db.Roles.Add(new ModuleRoleGrant { ModuleId = "zertifikate", Role = "network", Kind = GrantKind.User, Subject = $"{id:D}" });
            await db.SaveChangesAsync(Ct);
        });
    }

    private static async Task<CallToolResult> Call(McpClient agent, string action, string address)
        => await agent.CallToolAsync($"zertifikate_{action}", new Dictionary<string, object?> { ["address"] = address }, cancellationToken: Ct);

    private static string TextOf(CallToolResult result) => Assert.IsType<TextContentBlock>(Assert.Single(result.Content)).Text;

    private sealed class ModuleLogs : ILoggerProvider, ILogger
    {
        public ConcurrentQueue<string> Messages { get; } = new();

        public ILogger CreateLogger(string categoryName) => this;

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
            => Messages.Enqueue($"{formatter(state, exception)} {exception}");

        public void Dispose()
        {
        }
    }
}
