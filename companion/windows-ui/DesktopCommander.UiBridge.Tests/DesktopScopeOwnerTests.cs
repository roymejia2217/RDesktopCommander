using Microsoft.VisualStudio.TestTools.UnitTesting;
using System.Windows.Forms;

namespace DesktopCommander.UiBridge.Tests;

[TestClass]
public sealed class DesktopScopeOwnerTests
{
    [TestMethod]
    public void MissingIssuedGrantCannotInspectOrPerformActions()
    {
        bool allowed = false;
        using var owner = new SemanticDesktopActionOwner(() => allowed, TimeProvider.System);
        Assert.ThrowsExactly<InvalidOperationException>(() =>
            owner.Capture(new BridgeRequest { IncludeScreenshot = false }, CancellationToken.None));
        allowed = true;
        Assert.ThrowsExactly<InvalidOperationException>(() =>
            owner.Capture(new BridgeRequest { IncludeScreenshot = false }, CancellationToken.None),
            "Once native authority was absent, a later return of a boolean cannot resurrect it.");
        Assert.AreEqual(SemanticActionStatus.Denied,
            owner.Execute(new SemanticActionRequest(Guid.NewGuid(), "e1", SemanticActionKind.Invoke),
                CancellationToken.None));
    }

    [TestMethod]
    [TestCategory("InteractiveDesktop")]
    [Timeout(45000, CooperativeCancellation = true)]
    public async Task OneIssuedDesktopLeaseCanInspectAndActAcrossTwoWindowsWithoutNewConsent()
    {
        Assert.IsTrue(Environment.UserInteractive);
        using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(35));
        var token = cancellation.Token;
        var ready = new TaskCompletionSource<(Form First, Form Second)>(
            TaskCreationOptions.RunContinuationsAsynchronously);
        var firstClick = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var secondClick = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var ui = new Thread(() =>
        {
            try
            {
                using var first = new Form { Text = "RDC desktop window one", Width = 360, Height = 180 };
                using var second = new Form { Text = "RDC desktop window two", Width = 360, Height = 180 };
                var firstButton = new Button { Text = "RDC first window button", Width = 230 };
                var secondButton = new Button { Text = "RDC second window button", Width = 230 };
                firstButton.Click += (_, _) =>
                {
                    firstClick.TrySetResult();
                    // A native UIA Invoke opens/focuses another window. The
                    // worker must accept the completed action under the same
                    // desktop grant and allow inspection of its new foreground.
                    second.Activate();
                };
                secondButton.Click += (_, _) => secondClick.TrySetResult();
                first.Controls.Add(firstButton);
                second.Controls.Add(secondButton);
                first.Shown += (_, _) =>
                {
                    second.Show();
                    first.Activate();
                    ready.TrySetResult((first, second));
                };
                Application.Run(first);
            }
            catch (Exception error) { ready.TrySetException(error); }
        }) { IsBackground = true };
        ui.SetApartmentState(ApartmentState.STA);
        ui.Start();
        Form? main = null;
        Form? other = null;
        try
        {
            var windows = await ready.Task.WaitAsync(TimeSpan.FromSeconds(8), token);
            main = windows.First;
            other = windows.Second;
            bool permitted = true;
            using var owner = new SemanticDesktopActionOwner(() => permitted, TimeProvider.System);
            var request = new BridgeRequest { IncludeScreenshot = false, MaxElements = 80 };
            var first = owner.Capture(request, token);
            Assert.AreEqual(Environment.ProcessId, first.ForegroundProcessId);
            Assert.IsFalse(first.Elements.Any(element => element.Name == "RDC second window button"),
                "A snapshot must never include another window.");
            var firstTarget = first.Elements.Single(element => element.Name == "RDC first window button");
            var action = new SemanticActionRequest(Guid.ParseExact(first.SnapshotId, "N"),
                firstTarget.Id, SemanticActionKind.Invoke);
            Assert.AreEqual(SemanticActionStatus.Applied, owner.Execute(action, token));
            firstClick.Task.WaitAsync(TimeSpan.FromSeconds(5), token).GetAwaiter().GetResult();
            Assert.AreEqual(SemanticActionStatus.Denied, owner.Execute(action, token),
                "Stale references from the prior window cannot act on a new foreground.");
            var next = owner.Capture(request, token);
            Assert.AreNotEqual(first.SnapshotId, next.SnapshotId);
            Assert.IsFalse(next.Elements.Any(element => element.Name == "RDC first window button"));
            var secondTarget = next.Elements.Single(element => element.Name == "RDC second window button");
            Assert.AreEqual(SemanticActionStatus.Applied,
                owner.Execute(new SemanticActionRequest(Guid.ParseExact(next.SnapshotId, "N"),
                    secondTarget.Id, SemanticActionKind.Invoke), token));
            secondClick.Task.WaitAsync(TimeSpan.FromSeconds(5), token).GetAwaiter().GetResult();
            permitted = false;
            Assert.ThrowsExactly<InvalidOperationException>(() => owner.Capture(request, token));
            Assert.AreEqual(SemanticActionStatus.Denied,
                owner.Execute(new SemanticActionRequest(Guid.ParseExact(next.SnapshotId, "N"),
                    secondTarget.Id, SemanticActionKind.Invoke), token));
        }
        finally
        {
            if (main is not null && !main.IsDisposed) main.BeginInvoke(main.Close);
            Assert.IsTrue(ui.Join(TimeSpan.FromSeconds(5)), "UI fixture must close.");
        }
    }
}
