using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Toolbox.Abstractions;

namespace Toolbox.Zertifikate;

public sealed class ZertifikateModule : IModule
{
    public string Id => "zertifikate";

    public void ConfigureServices(IServiceCollection services, IConfiguration config)
    {
    }

    public void MapEndpoints(RouteGroupBuilder group)
        => group.MapGet("/", (ICurrentUser user) => T($"Hello {user.Name}").ToString());

    public void MapTools(ModuleTools tools)
        => tools.Read("zertifikate_greeting", "Greets the user.", (ICurrentUser user) => T($"Hello {user.Name}").ToString());
}
