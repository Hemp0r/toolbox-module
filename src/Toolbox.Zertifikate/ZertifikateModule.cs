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
        group.MapPost("/check", async (CheckRequest request, CertificateChecker checker, CancellationToken ct)
                => Results.Json(await checker.CheckAsync(TargetAddress.Parse(request.Address, request.Ip), ct), Json))
            .Produces<CheckResult>();
        group.MapPost("/versions", async (CheckRequest request, CertificateChecker checker, CancellationToken ct)
                => Results.Json(await checker.VersionsAsync(TargetAddress.Parse(request.Address, request.Ip), ct), Json))
            .Produces<VersionsResult>();
    }

    public void MapTools(ModuleTools tools)
    {
    }
}
