using System.Diagnostics;
using FlaUI.Core;
using FlaUI.Core.AutomationElements;
using FlaUI.Core.Tools;
using FlaUI.UIA3;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace RDesktopCommander.Settings.Acceptance.Tests;

/// <summary>
/// Launch the real Inno-created Start Menu shortcut in a reviewed disposable
/// Windows user session. The dialog is cancelled; no elevated operation occurs.
/// Separate native acceptance checks the actual installer and owned cleanup.
/// </summary>
[STATestClass]
[DoNotParallelize]
public sealed class SettingsShortcutJourneyTests
{
    private Process? _process;
    private Application? _application;
    private UIA3Automation? _automation;
    private Window? _window;
    private string _mode = string.Empty;

    [TestInitialize]
    public void OpenInstalledShortcut()
    {
        Assert.IsTrue(Environment.UserInteractive && Process.GetCurrentProcess().SessionId > 0,
            "E_UI_ACCEPTANCE_INTERACTIVE_DESKTOP_REQUIRED");
        _mode = Environment.GetEnvironmentVariable("RDC_EGUI_ACCEPTANCE_MODE") ?? "";
        Assert.IsTrue(_mode is "managed" or "standard",
            "E_UI_ACCEPTANCE_INSTALLED_MODE_REQUIRED");

        var expectedExecutable = Environment.GetEnvironmentVariable("RDC_EGUI_ACCEPTANCE_EXE");
        Assert.IsFalse(string.IsNullOrWhiteSpace(expectedExecutable),
            "E_UI_ACCEPTANCE_INSTALLED_EXE_REQUIRED");
        Assert.IsTrue(File.Exists(expectedExecutable), "E_UI_ACCEPTANCE_INSTALLED_EXE_MISSING");

        var startMenu = Environment.GetFolderPath(_mode == "managed"
            ? Environment.SpecialFolder.CommonPrograms
            : Environment.SpecialFolder.Programs);
        var name = _mode == "managed"
            ? "RDesktopCommander Managed Candidate - Settings.lnk"
            : "RDesktopCommander - Settings.lnk";
        var shortcut = Path.Combine(startMenu, name);
        Assert.IsTrue(File.Exists(shortcut),
            "E_UI_ACCEPTANCE_START_MENU_SHORTCUT_MISSING");

        // Use the Windows Shell to resolve the installed .lnk, not a
        // duplicate application copy or a synthetic UI.
        _process = Process.Start(new ProcessStartInfo(shortcut)
        {
            UseShellExecute = true,
        });
        Assert.IsNotNull(_process, "E_UI_ACCEPTANCE_SHORTCUT_LAUNCH_FAILED");
        Assert.IsTrue(
            string.Equals(
                Path.GetFullPath(expectedExecutable),
                Path.GetFullPath(_process.MainModule?.FileName ?? ""),
                StringComparison.OrdinalIgnoreCase),
            "E_UI_ACCEPTANCE_SHORTCUT_TARGET_MISMATCH");

        _application = Application.Attach(_process.Id);
        _automation = new UIA3Automation();
        _window = _application.GetMainWindow(_automation, TimeSpan.FromSeconds(20));
        Assert.IsNotNull(_window, "E_UI_ACCEPTANCE_SHORTCUT_WINDOW_MISSING");
        using var nativeTitle = Process.GetProcessById(_process!.Id);
        var caption = Retry.WhileNull(() =>
        {
            nativeTitle.Refresh();
            return string.IsNullOrWhiteSpace(nativeTitle.MainWindowTitle)
                ? null
                : nativeTitle.MainWindowTitle;
        }, timeout: TimeSpan.FromSeconds(10), interval: TimeSpan.FromMilliseconds(150));
        Assert.IsTrue(caption.Success && caption.Result is not null, "E_UI_ACCEPTANCE_WIN32_TITLE_MISSING");
        Assert.AreEqual("RDesktopCommander - Settings", caption.Result);
    }

    [TestCleanup]
    public void CloseInstalledProduct()
    {
        try
        {
            if (_process is not null && !_process.HasExited)
            {
                if (!_process.CloseMainWindow())
                {
                    _process.Kill(entireProcessTree: true);
                    Assert.Fail("E_UI_ACCEPTANCE_WIN32_CLOSE_UNAVAILABLE");
                }
                if (!_process.WaitForExit(5000))
                {
                    _process.Kill(entireProcessTree: true);
                    Assert.Fail("E_UI_ACCEPTANCE_INSTALLED_WINDOW_DID_NOT_CLOSE");
                }
            }
        }
        finally
        {
            _automation?.Dispose();
            _process?.Dispose();
        }
    }

    private AutomationElement Named(string name)
    {
        Assert.IsNotNull(_window);
        var found = Retry.WhileNull(
            () => _window.FindFirstDescendant(cf => cf.ByName(name)),
            timeout: TimeSpan.FromSeconds(10),
            interval: TimeSpan.FromMilliseconds(150));
        Assert.IsTrue(found.Success, $"E_UI_ACCEPTANCE_INSTALLED_ELEMENT_MISSING: {name}");
        Assert.IsNotNull(found.Result);
        return found.Result;
    }

    [TestMethod]
    [TestCategory("InstalledShortcut")]
    public void StartMenuOpensSettingsAndCancellationDoesNotStartRemoval()
    {
        Named("Tunnel");
        Named("Computer Use").Click();
        if (_mode == "managed")
        {
            Named("Local setup:");
            // The protected installer defaults to no enrollment. A separately
            // approved opt-in may leave an owner-verified, prepared service pair.
            // Test the actual eligible action for each state, never simulate UAC.
            var state = Retry.WhileNull(
                () => new[] { "Not configured", "Prepared", "Service running" }
                    .Select(label => _window!.FindFirstDescendant(cf => cf.ByName(label)))
                    .FirstOrDefault(element => element is not null),
                timeout: TimeSpan.FromSeconds(10),
                interval: TimeSpan.FromMilliseconds(150));
            Assert.IsTrue(state.Success && state.Result is not null,
                "E_UI_ACCEPTANCE_MANAGED_STATE_NOT_VERIFIED");
            var text = state.Result!.Name;
            if (text == "Not configured")
            {
                Named("Prepare Computer Use").Click();
                Named("Confirm local change");
                Named("Cancel").Click();
                Named("Not configured");
            }
            else if (text == "Prepared")
            {
                Named("Find windows");
                Named("Remove Computer Use").Click();
                Named("Confirm local change");
                Named("Cancel").Click();
                Named("Prepared");
            }
            else
            {
                // A running service is not a verified desktop grant.
                // Do not request revocation in a simple navigation test.
                Named("Stop session");
                Named("A local service is running. Desktop access is not verified.");
            }
            if (text != "Service running")
            {
                Assert.IsNull(_window!.FindFirstDescendant(cf => cf.ByName("Confirm local change")),
                    "E_UI_ACCEPTANCE_CANCEL_MUST_CLOSE_MODAL");
            }
        }
        else
        {
            Named("Computer Use needs the managed Windows installation.");
            Assert.IsNull(_window!.FindFirstDescendant(cf => cf.ByName("Prepare Computer Use")),
                "E_UI_ACCEPTANCE_STANDARD_INSTALL_MUST_NOT_ELEVATE");
            Assert.IsNull(_window.FindFirstDescendant(cf => cf.ByName("Start approved session")),
                "E_UI_ACCEPTANCE_STANDARD_INSTALL_MUST_NOT_START_SESSION");
            Assert.IsNull(_window.FindFirstDescendant(cf => cf.ByName("Stop session")),
                "E_UI_ACCEPTANCE_STANDARD_INSTALL_MUST_NOT_STOP_SESSION");
            Assert.IsNull(_window.FindFirstDescendant(cf => cf.ByName("Remove Computer Use")),
                "E_UI_ACCEPTANCE_STANDARD_INSTALL_MUST_NOT_REMOVE_SERVICE");
        }

        Named("Diagnostics").Click();
        Named("Tunnel").Click();
        // TestCleanup invokes the actual WindowPattern.Close and waits for exit.
    }
}