using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.DependencyInjection;

namespace Toolbox.Zertifikate;

/// <summary>Eine offene Verbindung. Freigeben schließt sie, auch während noch jemand liest.</summary>
internal sealed class Connection(Socket socket, IPAddress ip, IReadOnlyList<IPAddress> addresses) : IDisposable
{
    public Stream Stream { get; } = new NetworkStream(socket, ownsSocket: true);

    public IPAddress Ip => ip;

    /// <summary>Alle, die der Name ergab.</summary>
    public IReadOnlyList<IPAddress> Addresses => addresses;

    /// <summary>Dieselbe Verbindung, aber mit allem, was über den Namen schon bekannt ist.</summary>
    public Connection Knowing(IReadOnlyList<IPAddress> known) => new(socket, ip, known);

    public void Dispose() => Stream.Dispose();
}

internal sealed class Connector(
    [FromKeyedServices("zertifikate")] Func<string, CancellationToken, Task<IPAddress[]>> resolve, TimeProvider time)
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(5);

    /// <summary>Mehr Adressen eines Namens probiert die Prüfung nicht, sonst bliebe für jede zu wenig Zeit.</summary>
    private const int MaxTries = 4;

    /// <exception cref="UnreachableException">Mit dem Grund.</exception>
    public async Task<Connection> ConnectAsync(TargetAddress target, CancellationToken ct)
    {
        var addresses = await FindAsync(target, ct);
        var tries = addresses.Take(MaxTries).ToList();
        var refused = false;
        // Der Reihe nach und nicht gleichzeitig: So trifft dieselbe Prüfung immer denselben Server.
        foreach (var ip in tries)
        {
            var socket = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await Deadline.RunAsync(token => socket.ConnectAsync(ip, target.Port, token).AsTask(), Limit / tries.Count, time, ct);
                return new Connection(socket, ip, addresses);
            }
            catch (Exception ex) when (ex is SocketException or TimeoutException)
            {
                socket.Dispose();
                refused |= ex is SocketException { SocketErrorCode: SocketError.ConnectionRefused };
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }
        throw new UnreachableException(refused ? Codes.Refused : Codes.Timeout);
    }

    private async Task<IPAddress[]> FindAsync(TargetAddress target, CancellationToken ct)
    {
        if (target.Ip is { } given)
            return [given];
        if (IPAddress.TryParse(target.Host, out var own))
            return [own];
        try
        {
            var found = await Deadline.RunAsync(token => resolve(target.Host, token), Limit, time, ct);
            return found.Length > 0 ? found : throw new UnreachableException(Codes.DnsFailed);
        }
        catch (Exception ex) when (ex is SocketException or TimeoutException)
        {
            throw new UnreachableException(Codes.DnsFailed);
        }
    }
}

internal static class Deadline
{
    /// <summary>Bricht nach <paramref name="limit"/> ab und wartet nicht darauf, dass die Aufgabe es merkt.</summary>
    /// <exception cref="TimeoutException">Die Zeit ist um.</exception>
    public static async Task<TResult> RunAsync<TResult>(
        Func<CancellationToken, Task<TResult>> run, TimeSpan limit, TimeProvider time, CancellationToken ct)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var task = run(stop.Token);
        try
        {
            return await task.WaitAsync(limit, time, ct);
        }
        catch
        {
            await stop.CancelAsync();
            // Der Fehler kommt vielleicht erst, wenn niemand mehr wartet.
            _ = task.ContinueWith(static t => t.Exception, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously);
            throw;
        }
    }

    public static Task RunAsync(Func<CancellationToken, Task> run, TimeSpan limit, TimeProvider time, CancellationToken ct)
        => RunAsync(async token =>
        {
            await run(token);
            return true;
        }, limit, time, ct);
}
