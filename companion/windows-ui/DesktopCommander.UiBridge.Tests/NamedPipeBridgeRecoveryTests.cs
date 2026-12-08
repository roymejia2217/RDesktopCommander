using System.IO.Pipes;
using System.Text;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using DesktopCommander.UiBridge;

namespace DesktopCommander.UiBridge.Tests;

[TestClass]
public sealed class NamedPipeBridgeRecoveryTests
{
    [TestMethod]
    public async Task DisconnectedClientDuringReplyDoesNotKillBridgeOrBlockNextClient()
    {
        using var lifetime = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        var name = "rdc-bridge-disconnect-" + Guid.NewGuid().ToString("N");
        var entered = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        int requests = 0;
        var server = new NamedPipeBridgeServer(name, () =>
        {
            if (Interlocked.Increment(ref requests) != 1) return Task.CompletedTask;
            entered.TrySetResult(true);
            return release.Task;
        });
        var serving = server.RunAsync(lifetime.Token);
        var request = Encoding.UTF8.GetBytes("{\"method\":\"unsupported\"}\n");
        try
        {
            using (var first = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous))
            {
                await first.ConnectAsync(lifetime.Token);
                await first.WriteAsync(request, lifetime.Token);
                await first.FlushAsync(lifetime.Token);
                await entered.Task.WaitAsync(lifetime.Token);
            }
            release.TrySetResult(true);

            using var second = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
            await second.ConnectAsync(lifetime.Token);
            await second.WriteAsync(request, lifetime.Token);
            await second.FlushAsync(lifetime.Token);
            using var reader = new StreamReader(second, Encoding.UTF8, leaveOpen: true);
            var reply = await reader.ReadLineAsync(lifetime.Token);
            Assert.IsNotNull(reply);
            StringAssert.Contains(reply, "UNKNOWN_METHOD");
            Assert.IsFalse(serving.IsFaulted, "A disconnected peer must not terminate the bridge.");
        }
        finally
        {
            release.TrySetResult(true);
            lifetime.Cancel();
            try { await serving; }
            catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { }
        }
    }
}
