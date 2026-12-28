using System.Net;
using ModelContextProtocol.Protocol;

namespace Toolbox.Tests;

public sealed class ZertifikateTests : IDisposable
{
    private const string Url = "/api/zertifikate";

    private readonly ToolboxFactory _factory = new(["good", "zertifikate"]);

    public void Dispose() => _factory.Dispose();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Greets_the_signed_in_user()
    {
        var client = await _factory.CreateTokenClient("anna", "zertifikate");

        Assert.Equal("Hello anna", await Greet(client, "en"));
        Assert.Equal("Hallo anna", await Greet(client, "de"));
    }

    private static async Task<string> Greet(HttpClient client, string language)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, Url) { Headers = { { "Accept-Language", language } } };
        return await (await client.SendAsync(request, Ct)).Content.ReadAsStringAsync(Ct);
    }

    [Fact]
    public async Task Agent_can_greet()
    {
        await using var agent = await _factory.CreateMcpClient("anna", "zertifikate", write: false);

        var result = await agent.CallToolAsync("zertifikate_greeting", cancellationToken: Ct);

        Assert.Equal("Hallo anna", Assert.IsType<TextContentBlock>(Assert.Single(result.Content)).Text);
    }

    [Fact]
    public async Task Requires_a_token_for_this_module()
    {
        var other = await _factory.CreateTokenClient("anna", "good");

        Assert.Equal(HttpStatusCode.Unauthorized, (await _factory.CreateAnonymousClient().GetAsync(Url, Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await other.GetAsync(Url, Ct)).StatusCode);
    }
}
