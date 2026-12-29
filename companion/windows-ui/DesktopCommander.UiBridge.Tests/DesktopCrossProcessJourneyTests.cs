using System.Diagnostics;
using System.Threading;
using System.Windows.Forms;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace DesktopCommander.UiBridge.Tests;

/// <summary>
/// Real isolated Windows-process acceptance: the second UIA provider runs in
/// the existing separately built SCM test fixture, not in the test assembly.
/// Only CI-owned windows and events are used; never an operator's desktop.
/// </summary>
[STATestClass]
[DoNotParallelize]
public sealed class DesktopCrossProcessJourneyTests
{
    [TestMethod]
    [TestCategory("InteractiveDesktop")]
    [Timeout(90000, CooperativeCancellation = true)]
    public void OneDesktopLeaseWorksAcrossTwoDistinctApplicationProcesses()
    {
        Assert.IsTrue(Environment.UserInteractive && Process.GetCurrentProcess().SessionId > 0,
            "An actual interactive Windows desktop is required.");
        var fixtureExe = Environment.GetEnvironmentVariable("RDC_DESKTOP_CROSS_PROCESS_FIXTURE_EXE");
        Assert.IsFalse(string.IsNullOrWhiteSpace(fixtureExe), "The independent UI fixture path is required.");
        Assert.IsTrue(Path.IsPathFullyQualified(fixtureExe!) && File.Exists(fixtureExe),
            "The independent fixture must be a real published executable.");

        var ready = new TaskCompletionSource<Form>(TaskCreationOptions.RunContinuationsAsynchronously);
        var clicked = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var uiThread = new Thread(() =>
        {
            try
            {
                using var form = new Form { Text = "RDC desktop application A", Width = 370, Height = 185 };
                var button = new Button { Text = "RDC first application button", Width = 275 };
                button.Click += (_, _) => clicked.TrySetResult();
                form.Controls.Add(button);
                form.Shown += (_, _) => ready.TrySetResult(form);
                Application.Run(form);
            }
            catch (Exception error) { ready.TrySetException(error); }
        }) { IsBackground = true };
        uiThread.SetApartmentState(ApartmentState.STA);
        uiThread.Start();
        Form? firstWindow = null;
        Process? fixture = null;
        try
        {
            firstWindow = ready.Task.WaitAsync(TimeSpan.FromSeconds(10)).GetAwaiter().GetResult();
            bool issued = true;
            using var owner = new SemanticDesktopActionOwner(() => issued, TimeProvider.System);
            var request = new BridgeRequest { IncludeScreenshot = false, MaxElements = 120 };
            var first = owner.Capture(request, CancellationToken.None);
            Assert.AreEqual(Environment.ProcessId, first.ForegroundProcessId);
            var button = first.Elements.Single(e => e.Name == "RDC first application button");
            var firstAction = new SemanticActionRequest(Guid.ParseExact(first.SnapshotId, "N"),
                button.Id, SemanticActionKind.Invoke);
            Assert.AreEqual(SemanticActionStatus.Applied, owner.Execute(firstAction, CancellationToken.None));
            clicked.Task.WaitAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();

            var nonce = Guid.NewGuid().ToString("N");
            var prefix = @"Global\RDC-410-" + nonce;
            using var nativeReady = new EventWaitHandle(false, EventResetMode.ManualReset, prefix + "-ready");
            using var nativeClicked = new EventWaitHandle(false, EventResetMode.ManualReset, prefix + "-clicked");
            using var stop = new EventWaitHandle(false, EventResetMode.ManualReset, prefix + "-stop");
            var start = new ProcessStartInfo(fixtureExe!) { UseShellExecute = false };
            start.ArgumentList.Add(nonce);
            start.ArgumentList.Add("60");
            var spawned = Process.Start(start) ??
                throw new AssertFailedException("Separate WinForms fixture did not launch.");
            fixture = spawned;
            Assert.IsTrue(nativeReady.WaitOne(TimeSpan.FromSeconds(25)),
                "Independent process must publish a foreground witness.");
            Assert.IsFalse(spawned.HasExited, "Independent fixture exited before its UIA action.");
            Assert.AreEqual(Process.GetCurrentProcess().SessionId, spawned.SessionId);
            var second = owner.Capture(request, CancellationToken.None);
            Assert.AreEqual(spawned.Id, second.ForegroundProcessId);
            Assert.AreNotEqual(first.SnapshotId, second.SnapshotId);
            Assert.IsFalse(second.Elements.Any(e => e.Name == "RDC first application button"),
                "The independent application cannot inherit another window's elements.");
            var foreign = second.Elements.Single(e => e.Name == "RDC SCM acceptance button");
            Assert.AreEqual(SemanticActionStatus.Applied, owner.Execute(
                new SemanticActionRequest(Guid.ParseExact(second.SnapshotId, "N"),
                    foreign.Id, SemanticActionKind.Invoke), CancellationToken.None));
            Assert.IsTrue(nativeClicked.WaitOne(TimeSpan.FromSeconds(5)),
                "The other real process must report its own native button click.");
            Assert.AreEqual(SemanticActionStatus.StaleSnapshot,
                owner.Execute(new SemanticActionRequest(Guid.ParseExact(second.SnapshotId, "N"),
                    foreign.Id, SemanticActionKind.Invoke), CancellationToken.None),
                "A confirmed native effect cannot be replayed without a fresh snapshot.");

            stop.Set();
            Assert.IsTrue(fixture.WaitForExit(10000), "The owned fixture must exit after STOP.");
            Assert.AreEqual(0, fixture.ExitCode);
            firstWindow.Invoke(firstWindow.Activate);
            var returned = owner.Capture(request, CancellationToken.None);
            Assert.AreEqual(Environment.ProcessId, returned.ForegroundProcessId);
            Assert.AreNotEqual(first.SnapshotId, returned.SnapshotId);
            issued = false;
            Assert.ThrowsExactly<InvalidOperationException>(() =>
                owner.Capture(request, CancellationToken.None));
            Assert.AreEqual(SemanticActionStatus.Denied, owner.Execute(
                new SemanticActionRequest(Guid.ParseExact(returned.SnapshotId, "N"),
                    returned.Elements.Single(e => e.Name == "RDC first application button").Id,
                    SemanticActionKind.Invoke), CancellationToken.None));
        }
        finally
        {
            if (fixture is not null)
            {
                if (!fixture.HasExited)
                {
                    fixture.Kill(entireProcessTree: true);
                    Assert.IsTrue(fixture.WaitForExit(10000), "Owned fixture process must be reaped.");
                }
                fixture.Dispose();
            }
            if (firstWindow is not null && !firstWindow.IsDisposed)
                firstWindow.BeginInvoke(firstWindow.Close);
            Assert.IsTrue(uiThread.Join(TimeSpan.FromSeconds(5)), "First application fixture must shut down.");
        }
    }
}
