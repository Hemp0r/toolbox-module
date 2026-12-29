using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Org.BouncyCastle.Tls;

namespace Toolbox.Tests;

/// <summary>Zertifikate prüfen über die API, gegen Server auf diesem Rechner.</summary>
public sealed class ZertifikateTests : IDisposable
{
    private const string Host = "nas.test";

    private readonly ToolboxFactory _factory = new(["good", "zertifikate"]);
    private readonly TestCa _ca;
    private X509Certificate2Collection _intermediates = [];
    private Func<string, IPAddress[]> _resolve = _ => [IPAddress.Loopback];
    private readonly ModuleLogs _logs = new();

    public ZertifikateTests()
    {
        _ca = new TestCa(_factory.Clock.GetUtcNow());
        _factory.ReplaceModuleServices = services =>
        {
            services.AddKeyedSingleton<Func<string, CancellationToken, Task<IPAddress[]>>>(
                "zertifikate", (_, _) => (name, _) => Task.FromResult(_resolve(name)));
            services.AddKeyedSingleton<Func<string, X509Certificate2Collection>>(
                "zertifikate", (_, _) => name => name == "roots" ? [_ca.Root] : _intermediates);
            services.AddSingleton<ILoggerProvider>(_logs);
        };
    }

    public void Dispose() => _factory.Dispose();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static TimeSpan Days(double days) => TimeSpan.FromDays(days) + TimeSpan.FromHours(1);

    [Fact]
    public async Task Good_certificate_is_ok()
    {
        using var server = new TlsTestServer(_ca.Leaf(Days(60), Host, "*.home.test", "10.0.0.5"), [_ca.Intermediate]);

        var result = await Check(server);

        Says(result, "ok");
        Assert.Equal((Host, server.Port, "127.0.0.1"), (Text(result, "host"), result.GetProperty("port").GetInt32(), Text(result, "ip")));
        Assert.Equal(["127.0.0.1"], Strings(result, "addresses"));
        Assert.Equal([Host, "*.home.test", "10.0.0.5"], Strings(result, "names"));
        Assert.Equal(60, result.GetProperty("daysLeft").GetInt32());
        Assert.Equal(_factory.Clock.GetUtcNow().AddDays(60).AddHours(1).UtcDateTime, result.GetProperty("notAfter").GetDateTime(), TimeSpan.FromSeconds(1));
        Assert.Equal(DateTimeKind.Utc, result.GetProperty("notAfter").GetDateTime().Kind);
        Assert.Equal(TestCa.Company, Text(result, "issuer"));
        Assert.Contains(Text(result, "tls"), new[] { "1.2", "1.3" });
        Assert.StartsWith("TLS_", Text(result, "cipher"));
        Assert.Equal(["Server", TestCa.IntermediateName, "Test Root"], Strings(result, "chain"));
        Assert.Matches(@"^\d{4}-\d\d-\d\d$", Text(result, "caListDate"));
        var sent = result.GetProperty("sent").EnumerateArray().ToList();
        Assert.Equal(["CN=Server", $"CN={TestCa.IntermediateName}, O={TestCa.Company}"], sent.Select(c => Text(c, "subject")));
        Assert.Equal(("RSA 2048", "serverAuth"), (Text(sent[0], "key"), Assert.Single(Strings(sent[0], "usages"))));
        using var pem = X509Certificate2.CreateFromPem(Text(sent[1], "pem"));
        Assert.Equal(_ca.Intermediate.RawData, pem.RawData);
        Assert.Equal((64, 40), (Text(sent[0], "sha256")!.Length, Text(sent[0], "sha1")!.Length));
        Assert.Contains(Host, server.Names);
    }

    [Fact]
    public async Task Expired()
    {
        using var server = new TlsTestServer(_ca.Leaf(TimeSpan.FromDays(-3), Host), [_ca.Intermediate]);

        var result = await Check(server);

        Says(result, "error", "expired");
        Assert.Equal([Host], Strings(result, "names"));
        Assert.True(result.GetProperty("daysLeft").GetInt32() < 0);
    }

    [Fact]
    public async Task Not_yet_valid()
    {
        using var server = new TlsTestServer(_ca.FutureLeaf(Host), [_ca.Intermediate]);

        Says(await Check(server), "error", "not_yet_valid");
    }

    [Fact]
    public async Task Name_mismatch()
    {
        using var server = new TlsTestServer(_ca.Leaf(Days(60), "other.test"), [_ca.Intermediate]);
        using var unnamed = new TlsTestServer(_ca.Leaf(Days(60)), [_ca.Intermediate]);

        Says(await Check(server), "error", "name_mismatch");
        Says(await Check(unnamed), "error", "name_mismatch");
    }

    [Fact]
    public async Task Address_without_a_name_is_compared_too()
    {
        using var server = new TlsTestServer(_ca.Leaf(Days(60), "127.0.0.1"), [_ca.Intermediate]);

        Says(await Check(server, "127.0.0.1"), "ok");
        Assert.All(server.Names, Assert.Null);
    }

    [Fact]
    public async Task Self_signed()
    {
        using var server = new TlsTestServer(_ca.SelfSigned(Host), []);

        Says(await Check(server), "warning", "self_signed");
    }

    [Theory]
    [InlineData(13.98, 13, "expires_soon")]
    [InlineData(14.02, 14, null)]
    public async Task Expires_soon_below_14_days(double days, int left, string? problem)
    {
        using var server = new TlsTestServer(_ca.Leaf(TimeSpan.FromDays(days), Host), [_ca.Intermediate]);

        var result = await Check(server);

        Assert.Equal(left, result.GetProperty("daysLeft").GetInt32());
        Says(result, problem is null ? "ok" : "warning", problem is null ? [] : [problem]);
    }

    [Fact]
    public async Task Missing_intermediate_is_named()
    {
        _intermediates = [_ca.Intermediate];
        using var server = new TlsTestServer(_ca.Leaf(Days(60), Host), []);

        var result = await Check(server);

        Says(result, "warning", "intermediate_missing");
        Assert.Equal(TestCa.IntermediateName, Text(result, "missingIntermediate"));
        Assert.Equal(["Server", TestCa.IntermediateName, "Test Root"], Strings(result, "chain"));
        Assert.Single(result.GetProperty("sent").EnumerateArray());
    }

    [Fact]
    public async Task Unknown_issuer()
    {
        var other = new TestCa(_factory.Clock.GetUtcNow(), "Other Root");
        using var alone = new TlsTestServer(_ca.Leaf(Days(60), Host), []);
        using var foreign = new TlsTestServer(other.Leaf(Days(60), Host), [other.Intermediate, other.Root]);

        Says(await Check(alone), "warning", "unknown_issuer");
        Says(await Check(foreign), "warning", "unknown_issuer");
    }

    [Fact]
    public async Task Expired_intermediate_is_never_ok()
    {
        Assert.SkipWhen(OperatingSystem.IsMacOS(), "macOS lässt beim Verbinden abgelaufene Zwischenzertifikate weg, das Modul bekommt sie nie zu sehen.");
        using var server = new TlsTestServer(_ca.Leaf(Days(60), Host), [_ca.ExpiredIntermediate]);

        var result = await Check(server);

        Says(result, "error", "chain_invalid");
        Assert.Equal($"NotTimeValid: {TestCa.IntermediateName}", Text(result, "chainError"));
    }

    [Fact]
    public async Task Several_problems_worst_first()
    {
        using var server = new TlsTestServer(_ca.Leaf(TimeSpan.FromDays(-3), "other.test"), []);

        Says(await Check(server), "error", "expired", "name_mismatch", "unknown_issuer");
    }

    [Fact]
    public async Task Other_ip_is_used()
    {
        _resolve = _ => throw new InvalidOperationException("Der Name spielt keine Rolle.");
        using var server = new TlsTestServer(_ca.Leaf(Days(60), Host), [_ca.Intermediate]);

        var result = await Check(server, ip: "127.0.0.1");

        Says(result, "ok");
        Assert.Equal("127.0.0.1", Text(result, "ip"));
        Assert.Contains(Host, server.Names);
    }

    [Fact]
    public async Task Next_address_is_tried()
    {
        // Auf ::1 hört niemand.
        _resolve = _ => [IPAddress.IPv6Loopback, IPAddress.Loopback];
        using var server = new TlsTestServer(_ca.Leaf(Days(60), Host), [_ca.Intermediate]);

        var result = await Check(server);

        Says(result, "ok");
        Assert.Equal(["::1", "127.0.0.1"], Strings(result, "addresses"));
        Assert.Equal("127.0.0.1", Text(result, "ip"));
    }

    [Fact]
    public async Task Unknown_name()
    {
        _resolve = _ => throw new SocketException((int)SocketError.HostNotFound);
        Says(await Check($"{Host}:443"), "unreachable", "dns_failed");
        _resolve = _ => [];
        Says(await Check($"{Host}:443"), "unreachable", "dns_failed");
    }

    [Fact]
    public async Task Closed_port()
    {
        int port;
        using (var server = TlsTestServer.Silent())
            port = server.Port;

        Says(await Check($"{Host}:{port}"), "unreachable", "refused");
    }

    [Fact]
    public async Task Plain_http()
    {
        using var server = TlsTestServer.Http();

        Says(await Check(server), "unreachable", "no_tls");
    }

    [Fact]
    public async Task Silent_server_times_out()
    {
        using var server = TlsTestServer.Silent();

        var result = await WhileTimePasses(Check(server), () => server.Connections > 0);

        Says(result, "unreachable", "timeout");
        await EventuallyAsync(() => server.Open == 0);
    }

    [Fact]
    public async Task Old_server_still_shows_its_certificate()
    {
        using var server = new TlsTestServer(_ca.Leaf(Days(5), Host), [_ca.Intermediate], [ProtocolVersion.TLSv10]);

        var result = await Check(server);

        Says(result, "warning", "old_tls_only", "expires_soon");
        Assert.Equal("1.0", Text(result, "tls"));
        Assert.StartsWith("TLS_", Text(result, "cipher"));
        Assert.Equal([Host], Strings(result, "names"));
        Assert.Equal(2, result.GetProperty("sent").GetArrayLength());
        Assert.All(server.Names, name => Assert.Equal(Host, name));
    }

    [Fact]
    public async Task Certificate_is_shown_although_the_server_wants_one_too()
    {
        using var server = new TlsTestServer(
            _ca.Leaf(Days(60), Host), [_ca.Intermediate], [ProtocolVersion.TLSv12], wantsClientCertificate: true);

        var result = await Check(server);

        Says(result, "ok");
        Assert.Equal([Host], Strings(result, "names"));
        Assert.Equal("1.2", Text(result, "tls"));
    }

    [Fact]
    public async Task Failed_handshake_is_not_called_no_tls()
    {
        using var refusing = TlsTestServer.Refusing(AlertDescription.handshake_failure);
        using var hangingUp = TlsTestServer.HangingUp();

        Says(await Check(refusing), "unreachable", "handshake_failed");
        Says(await Check(hangingUp), "unreachable", "handshake_failed");
    }

    public static TheoryData<string, string, string, string> Servers => new()
    {
        { "alle", "warning", "old_tls_offered", "offered offered offered offered" },
        { "1.0", "warning", "old_tls_offered", "not_offered not_offered not_offered offered" },
        { "1.2", "ok", "", "not_offered offered not_offered not_offered" },
        { "1.3", "ok", "", "offered not_offered not_offered not_offered" },
        // Nichts davon heißt, dass der Server eine Version nicht kann.
        { "legt auf", "unreachable", "handshake_failed", "unknown unknown unknown unknown" },
        { "lehnt ab", "unreachable", "handshake_failed", "unknown unknown unknown unknown" },
        { "http", "unreachable", "no_tls", "unknown unknown unknown unknown" },
    };

    [Theory]
    [MemberData(nameof(Servers))]
    public async Task Versions_are_told_apart(string kind, string status, string problem, string offered)
    {
        TlsTestServer With(params ProtocolVersion[] versions) => new(_ca.Leaf(Days(60), Host), [_ca.Intermediate], versions);
        using var server = kind switch
        {
            "alle" => With(ProtocolVersion.TLSv13, ProtocolVersion.TLSv12, ProtocolVersion.TLSv11, ProtocolVersion.TLSv10),
            "1.0" => With(ProtocolVersion.TLSv10),
            "1.2" => With(ProtocolVersion.TLSv12),
            "1.3" => With(ProtocolVersion.TLSv13),
            "legt auf" => TlsTestServer.HangingUp(),
            "lehnt ab" => TlsTestServer.Refusing(AlertDescription.handshake_failure),
            _ => TlsTestServer.Http(),
        };

        var result = await Versions(server);

        Says(result, status, problem.Split(' ', StringSplitOptions.RemoveEmptyEntries));
        Assert.Equal("1.3 1.2 1.1 1.0", string.Join(' ', result.GetProperty("versions").EnumerateArray().Select(v => Text(v, "version"))));
        Assert.Equal(offered, Offered(result));
        Assert.Equal((Host, server.Port, "127.0.0.1"), (Text(result, "host"), result.GetProperty("port").GetInt32(), Text(result, "ip")));
        await EventuallyAsync(() => server.Open == 0);
    }

    /// <summary>Streng eingestellte Server lassen nur AES-256 zu, alte Geräte manchmal nur 3DES oder Camellia.</summary>
    [Theory]
    [InlineData(CipherSuite.TLS_AES_256_GCM_SHA384, "1.3")]
    [InlineData(CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, "1.2")]
    [InlineData(CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA, "1.0")]
    [InlineData(CipherSuite.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA, "1.0")]
    [InlineData(CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384, "1.2")]
    public async Task Servers_with_a_single_cipher_are_understood(int suite, string version)
    {
        var spoken = version switch { "1.3" => ProtocolVersion.TLSv13, "1.2" => ProtocolVersion.TLSv12, _ => ProtocolVersion.TLSv10 };
        using var server = new TlsTestServer(_ca.Leaf(Days(60), Host), [_ca.Intermediate], [spoken], suites: [suite]);

        var versions = await Versions(server);
        var result = await Check(server);

        Assert.Equal(version, Assert.Single(versions.GetProperty("versions").EnumerateArray(), v => Text(v, "offered") == "offered").GetProperty("version").GetString());
        Assert.Equal((version, 2), (Text(result, "tls"), result.GetProperty("sent").GetArrayLength()));
    }

    /// <summary>Wer drei Versionen ablehnt, hat geantwortet. „Der Server antwortet nicht“ wäre dann falsch.</summary>
    [Fact]
    public async Task Server_that_refuses_some_versions_did_answer()
    {
        var count = 0;
        using var server = new TlsTestServer(stream =>
        {
            TlsTestServer.ReadHello(stream);
            if (Interlocked.Increment(ref count) <= 3)
                stream.Write([21, 3, 3, 0, 2, 2, (byte)AlertDescription.protocol_version]);
            stream.ReadExactly(new byte[1]);
        });

        var result = await WhileTimePasses(Versions(server), () => Volatile.Read(ref count) == 4);

        Says(result, "unreachable", "handshake_failed");
        Assert.Equal(["not_offered", "not_offered", "not_offered", "unknown"], Offered(result).Split(' ').Order());
    }

    [Fact]
    public async Task Versions_stop_after_20_seconds()
    {
        using var server = TlsTestServer.Silent();
        var started = _factory.Clock.GetUtcNow();

        var result = await WhileTimePasses(Versions(server), () => server.Connections == 4);

        Says(result, "unreachable", "timeout");
        Assert.Equal("unknown unknown unknown unknown", Offered(result));
        Assert.InRange(_factory.Clock.GetUtcNow() - started, TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(20));
        await EventuallyAsync(() => server.Open == 0);
    }

    [Fact]
    public async Task Versions_of_an_unknown_name()
    {
        _resolve = _ => [];

        var result = await (await Post("versions", new { address = Host })).Content.ReadFromJsonAsync<JsonElement>(Ct);

        Says(result, "unreachable", "dns_failed");
        Assert.Empty(result.GetProperty("versions").EnumerateArray());
    }

    private static string Offered(JsonElement result)
        => string.Join(' ', result.GetProperty("versions").EnumerateArray().Select(v => Text(v, "offered")));

    private async Task<JsonElement> Versions(TlsTestServer server)
    {
        var response = await Post("versions", new { address = $"{Host}:{server.Port}" });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await response.Content.ReadFromJsonAsync<JsonElement>(Ct);
    }

    [Fact]
    public async Task Wrong_input_is_refused()
    {
        var client = await _factory.CreateSessionClient("anna");
        foreach (var (body, detail) in new[]
        {
            ("""{"address":"http://nas"}""", "Prüfen lassen sich nur https-Adressen."),
            ("""{"address":"nas","ip":"nas"}""", "Das ist keine gültige IP-Adresse."),
            ("{}", "Gib eine Adresse ein."),
        })
        {
            var response = await client.PostAsync("/api/zertifikate/check", new StringContent(body, System.Text.Encoding.UTF8, "application/json"), Ct);
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            Assert.Equal(detail, Text(await response.Content.ReadFromJsonAsync<JsonElement>(Ct), "detail"));
        }
    }

    [Fact]
    public async Task Nothing_reaches_the_log()
    {
        const string secret = "geheimnis.test";
        using var good = new TlsTestServer(_ca.Leaf(Days(60), secret), [_ca.Intermediate]);
        using var http = TlsTestServer.Http();
        using var hangingUp = TlsTestServer.HangingUp();

        foreach (var server in new[] { good, http, hangingUp })
            await Check(server, secret);
        _resolve = name => throw new SocketException((int)SocketError.HostNotFound);
        await Check(secret);
        await Post("check", new { address = $"https://anna:{secret}@nas" });

        Assert.NotEmpty(_factory.LogMessages);
        Assert.DoesNotContain(_factory.LogMessages.Concat(_logs.Messages), m => m.Contains(secret) || m.Contains("127.0.0.1:"));
    }

    [Fact]
    public async Task Requires_a_token_for_this_module()
    {
        var other = await _factory.CreateTokenClient("anna", "good");

        Assert.Equal(HttpStatusCode.Unauthorized,
            (await _factory.CreateAnonymousClient().PostAsJsonAsync("/api/zertifikate/check", new { address = "nas" }, Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await other.PostAsJsonAsync("/api/zertifikate/check", new { address = "nas" }, Ct)).StatusCode);
    }

    private Task<JsonElement> Check(TlsTestServer server, string host = Host, string? ip = null) => Check($"{host}:{server.Port}", ip);

    private async Task<JsonElement> Check(string address, string? ip = null)
    {
        var response = await Post("check", new { address, ip });
        Assert.True(response.StatusCode == HttpStatusCode.OK, $"{response.StatusCode}: {await response.Content.ReadAsStringAsync(Ct)}\n{string.Join('\n', _logs.Messages)}");
        return await response.Content.ReadFromJsonAsync<JsonElement>(Ct);
    }

    private async Task<HttpResponseMessage> Post(string route, object body)
        => await (await _factory.CreateSessionClient("anna")).PostAsJsonAsync($"/api/zertifikate/{route}", body, Ct);

    /// <summary>Stellt die Uhr vor, bis die Antwort da ist, aber erst, wenn es etwas zu warten gibt.</summary>
    private async Task<T> WhileTimePasses<T>(Task<T> answer, Func<bool> started)
    {
        await EventuallyAsync(started);
        for (var i = 0; i < 60 && !answer.IsCompleted; i++)
        {
            await Task.WhenAny(answer, Task.Delay(100, Ct));
            _factory.Clock.Advance(TimeSpan.FromSeconds(1));
        }
        return await answer;
    }

    private static async Task EventuallyAsync(Func<bool> condition)
    {
        for (var i = 0; i < 500 && !condition(); i++)
            await Task.Delay(20, Ct);
        Assert.True(condition());
    }

    private static void Says(JsonElement result, string status, params string[] problems)
        => Assert.Equal((status, string.Join(' ', problems)), (Text(result, "status"), string.Join(' ', Strings(result, "problems"))));

    private static string? Text(JsonElement element, string name) => element.GetProperty(name).GetString();

    private static string[] Strings(JsonElement element, string name) => [.. element.GetProperty(name).EnumerateArray().Select(e => e.GetString()!)];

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
