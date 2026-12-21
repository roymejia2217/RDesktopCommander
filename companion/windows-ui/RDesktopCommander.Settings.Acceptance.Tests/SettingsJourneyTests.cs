using System.Diagnostics;
using FlaUI.Core;
using FlaUI.Core.Tools;
using FlaUI.UIA3;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace RDesktopCommander.Settings.Acceptance.Tests;

/// <summary>
/// Drives the actual egui Settings window through Microsoft UI Automation.
/// FlaUI launches the process; it does not substitute an untrusted UI tree.
/// </summary>
[STATestClass]
[DoNotParallelize]
public sealed class SettingsJourneyTests
{
    private Application? _application;
    private UIA3Automation? _automation;
    private NativeUiNavigation? _controls;

    [TestInitialize]
    public void OpenProduct()
    {
        Assert.IsTrue(Environment.UserInteractive && Process.GetCurrentProcess().SessionId > 0,
            "E_UI_ACCEPTANCE_INTERACTIVE_DESKTOP_REQUIRED");
        var executable = Environment.GetEnvironmentVariable("RDC_EGUI_ACCEPTANCE_EXE");
        Assert.IsFalse(string.IsNullOrWhiteSpace(executable),
            "E_UI_ACCEPTANCE_EXE_REQUIRED");
        Assert.IsTrue(File.Exists(executable), "E_UI_ACCEPTANCE_PRODUCT_MISSING");
        Assert.AreEqual("source",
            Environment.GetEnvironmentVariable("RDC_EGUI_ACCEPTANCE_MODE"),
            "E_UI_ACCEPTANCE_SOURCE_MODE_REQUIRED");

        _application = Application.Launch(executable);
        _automation = new UIA3Automation();
        var nativeWindow = _application.GetMainWindow(_automation, TimeSpan.FromSeconds(20));
        Assert.IsNotNull(nativeWindow, "E_UI_ACCEPTANCE_MAIN_WINDOW_MISSING");
        _controls = new NativeUiNavigation(_application.ProcessId);

        using var process = Process.GetProcessById(_application.ProcessId);
        var title = Retry.WhileNull(() =>
        {
            process.Refresh();
            return string.IsNullOrWhiteSpace(process.MainWindowTitle)
                ? null
                : process.MainWindowTitle;
        }, timeout: TimeSpan.FromSeconds(10), interval: TimeSpan.FromMilliseconds(150));
        Assert.IsTrue(title.Success, "E_UI_ACCEPTANCE_WIN32_TITLE_MISSING");
        Assert.AreEqual("RDesktopCommander - Settings", title.Result);
    }

    [TestCleanup]
    public void CloseProduct()
    {
        try
        {
            if (_application is not null && !_application.HasExited)
            {
                using var process = Process.GetProcessById(_application.ProcessId);
                if (!process.CloseMainWindow())
                {
                    process.Kill(entireProcessTree: true);
                    Assert.Fail("E_UI_ACCEPTANCE_WIN32_CLOSE_UNAVAILABLE");
                }
                if (!process.WaitForExit(5000))
                {
                    process.Kill(entireProcessTree: true);
                    Assert.Fail("E_UI_ACCEPTANCE_CLOSE_DID_NOT_EXIT");
                }
            }
        }
        finally
        {
            _automation?.Dispose();
        }
    }

    private void RequireFailClosedSourceTunnelScreen()
    {
        Assert.IsNotNull(_controls);
        // The source checkout may have no installed layout or it may resolve
        // its own source layout without an installed operator runtime. Both
        // must be reported as unavailable, never as approved desktop access.
        var observed = Retry.WhileNull(
            () => new[] { "Installation layout not found.", "Status unavailable" }
                .FirstOrDefault(name => _controls.Find(name) is not null),
            timeout: TimeSpan.FromSeconds(10),
            interval: TimeSpan.FromMilliseconds(150));
        Assert.IsTrue(observed.Success && observed.Result is not null,
            "E_UI_ACCEPTANCE_SOURCE_TUNNEL_STATE_NOT_VERIFIED");
    }
    [TestMethod]
    [TestCategory("SourceNavigation")]
    public void NativeSettingsNavigatesTunnelComputerUseDiagnosticsAndCloses()
    {
        Assert.IsNotNull(_controls);
        _controls.Required("Tunnel");
        _controls.Required("Computer Use");
        _controls.Required("Diagnostics");
        _controls.Required("Refresh");

        _controls.Activate("Computer Use");
        _controls.Required("Computer Use needs the managed Windows installation.");
        Assert.IsNull(_controls.Find("Prepare Computer Use"),
            "An unmanaged Settings process must not offer privileged setup.");
        Assert.IsNull(_controls.Find("Remove Computer Use"),
            "An unmanaged Settings process must not offer privileged retirement.");
        Assert.IsNull(_controls.Find("Start approved session"),
            "An unmanaged Settings process cannot admit a protected session.");
        Assert.IsNull(_controls.Find("Stop session"),
            "An unmanaged Settings process cannot revoke protected sessions.");

        _controls.Activate("Tunnel");
        RequireFailClosedSourceTunnelScreen();
        _controls.Activate("Diagnostics");
        RequireFailClosedSourceTunnelScreen();
        _controls.Activate("Computer Use");
        _controls.Activate("Tunnel");
        // TestCleanup uses the native Win32 window close and verifies process exit.
    }
    [TestMethod]
    [TestCategory("SourceNavigation")]
    public void UnmanagedSettingsRefreshAcrossAllTabsNeverGrantsComputerUse()
    {
        Assert.IsNotNull(_controls);
        _controls.Required("Tunnel");
        _controls.Activate("Refresh");
        RequireFailClosedSourceTunnelScreen();

        _controls.Activate("Diagnostics");
        _controls.Activate("Refresh");
        RequireFailClosedSourceTunnelScreen();

        _controls.Activate("Computer Use");
        _controls.Required("Computer Use needs the managed Windows installation.");
        _controls.Required("The standard tunnel installation cannot grant desktop access.");
        _controls.Activate("Refresh");
        _controls.Required("Computer Use needs the managed Windows installation.");

        foreach (var forbidden in new[]
        {
            "Prepare Computer Use", "Remove Computer Use",
            "Find windows", "Start approved session", "Stop session",
            "Confirm local change", "Request session"
        })
        {
            Assert.IsNull(_controls.Find(forbidden),
                $"E_UI_ACCEPTANCE_UNMANAGED_REFRESH_EXPOSED_PRIVILEGED_CONTROL: {forbidden}");
        }

        _controls.Activate("Tunnel");
        RequireFailClosedSourceTunnelScreen();
    }
}
