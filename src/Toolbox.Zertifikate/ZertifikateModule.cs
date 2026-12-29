using System.ComponentModel;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Toolbox.Abstractions;

namespace Toolbox.Zertifikate;

public sealed class ZertifikateModule : IModule
{
    /// <summary>Aus module.json. Wer sie hat, darf über Agenten und Tokens jedes Gerät im Heimnetz ansprechen.</summary>
    private const string Role = "network";

    private const string AddressHint = "Host name, IP address or https URL, with an optional port (443 is the default). Example: nas.local:8443";
    private const string IpHint = "Connect to this IP address instead of the one the name resolves to. The name is still sent and compared";

    /// <summary>Gilt für beide Werkzeuge. Kennungen bleiben für immer, neue dürfen dazukommen.</summary>
    private const string Unreachable = """
        An unreachable server is a result, not an error. "problems" then says why: dns_failed (the name is unknown), refused (nothing listens on the port),
        timeout, no_tls (something answers, but not with TLS), handshake_failed (TLS starts, but fails).
        """;

    /// <summary>Ohne leere Felder, so wie bei den Werkzeugen.</summary>
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    public string Id => "zertifikate";

    public void ConfigureServices(IServiceCollection services, IConfiguration config)
    {
        // Tests ersetzen beides, sie kommen ohne Internet und mit eigenen CAs aus.
        services.AddKeyedSingleton<Func<string, CancellationToken, Task<IPAddress[]>>>(
            Id, (_, _) => (name, ct) => Dns.GetHostAddressesAsync(name, ct));
        services.AddKeyedSingleton<Func<string, X509Certificate2Collection>>(Id, (_, _) => CaLists.Load);
        services.AddSingleton<Connector>();
        services.AddSingleton<CertificateChecker>();
    }

    public void MapEndpoints(RouteGroupBuilder group)
    {
        group.MapPost("/check", async (CheckRequest request, HttpRequest http, ICurrentUser user, CertificateChecker checker, CancellationToken ct) =>
        {
            RequireRoleOutsideThePage(http, user);
            return Results.Json(await checker.CheckAsync(TargetAddress.Parse(request.Address, request.Ip), ct), Json);
        }).Produces<CheckResult>();
        group.MapPost("/versions", async (CheckRequest request, HttpRequest http, ICurrentUser user, CertificateChecker checker, CancellationToken ct) =>
        {
            RequireRoleOutsideThePage(http, user);
            return Results.Json(await checker.VersionsAsync(TargetAddress.Parse(request.Address, request.Ip), ct), Json);
        }).Produces<VersionsResult>();
    }

    public void MapTools(ModuleTools tools)
    {
        tools.Read("zertifikate_check", $"""
            Checks the TLS certificate of a server and says what is wrong with it. The same input always gives the same fields and codes; only new codes may be added.
            "status" is ok, warning, error or unreachable. "problems" lists codes, the most serious first.
            Errors: expired, not_yet_valid, name_mismatch (the certificate is for other names, see "names"), chain_invalid (see "chainError").
            Warnings: self_signed, unknown_issuer (no public CA, common in home networks), intermediate_missing (the server does not send the certificate named in
            "missingIntermediate"; some clients fail), old_tls_only (TLS 1.1 or older), expires_soon (less than 14 days, see "daysLeft").
            {Unreachable}
            Trust is judged by Mozilla's CA list as of "caListDate". Revocation is not checked. Times are UTC.
            """,
            async ([Description(AddressHint)] string address, ICurrentUser user, CertificateChecker checker, CancellationToken ct,
                [Description(IpHint)] string? ip = null) =>
            {
                RequireRole(user);
                var result = await checker.CheckAsync(TargetAddress.Parse(address, ip), ct);
                // Ein Agent kann damit nichts anfangen, und es kostet ihn viel Platz.
                return ToJson(result with { Sent = [.. result.Sent.Select(certificate => certificate with { Pem = null })] });
            });
        tools.Read("zertifikate_versions", $"""
            Finds out which TLS versions a server offers, 1.3 to 1.0, one connection each. Takes up to 20 seconds.
            "offered" is offered, not_offered (the server clearly refused the version) or unknown (no clear answer, so do not read it as not offered).
            "status" is ok, warning (with the code old_tls_offered: TLS 1.0 or 1.1 is offered) or unreachable.
            {Unreachable}
            """,
            async ([Description(AddressHint)] string address, ICurrentUser user, CertificateChecker checker, CancellationToken ct,
                [Description(IpHint)] string? ip = null) =>
            {
                RequireRole(user);
                return ToJson(await checker.VersionsAsync(TargetAddress.Parse(address, ip), ct));
            });
    }

    /// <summary>Selbst umgewandelt, damit Agenten und Skripte wirklich dasselbe bekommen.</summary>
    private static JsonElement ToJson<TResult>(TResult result) => JsonSerializer.SerializeToElement(result, Json);

    /// <summary>Auf der Seite sitzt ein Mensch. Alles andere, auch Unbekanntes, braucht die Rolle.</summary>
    private static void RequireRoleOutsideThePage(HttpRequest http, ICurrentUser user)
    {
        if (http.Headers[ModuleProtocol.Caller].ToString() != ModuleProtocol.CallerSession)
            RequireRole(user);
    }

    private static void RequireRole(ICurrentUser user)
    {
        if (!user.HasRole(Role))
            throw new RejectedException(T($"You need the role “Agents and scripts” for this. An administrator can grant it."), 403);
    }
}
