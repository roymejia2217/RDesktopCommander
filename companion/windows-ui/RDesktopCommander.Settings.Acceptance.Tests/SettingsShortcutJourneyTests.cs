using System.Diagnostics;
using System.Security.Principal;
using System.Text.Json;
using FlaUI.Core;
using FlaUI.Core.Tools;
using FlaUI.UIA3;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace RDesktopCommander.Settings.Acceptance.Tests;

/// <summary>
/// Launches the actual Inno-created Start Menu shortcut in a disposable
/// Windows session. Cancellation is checked without requesting elevation.
/// </summary>
[STATestClass]
[DoNotParallelize]
public sealed class SettingsShortcutJourneyTests
{
    private Process? _process;
    private bool _nativeWindowVerified;
    private UIA3Automation? _automation;
    private NativeUiNavigation? _controls;
    private string _mode = string.Empty;

    [TestInitialize]
    public void OpenInstalledShortcut()
    {
        Assert.IsTrue(Environment.UserInteractive && Process.GetCurrentProcess().SessionId > 0,
            "E_UI_ACCEPTANCE_INTERACTIVE_DESKTOP_REQUIRED");
        var expectedSid = Environment.GetEnvironmentVariable("RDC_EGUI_ACCEPTANCE_EXPECTED_SID");
        Assert.IsFalse(string.IsNullOrWhiteSpace(expectedSid),
            "E_UI_ACCEPTANCE_EXPECTED_SID_MISSING");
        using (var identity = WindowsIdentity.GetCurrent())
        {
            Assert.AreEqual(expectedSid, identity.User?.Value,
                "E_UI_ACCEPTANCE_RUNNING_AS_WRONG_SID");
            Assert.IsTrue(identity.IsAuthenticated && !identity.IsSystem,
                "E_UI_ACCEPTANCE_UNTRUSTED_WINDOWS_PRINCIPAL");
            Assert.IsFalse(new WindowsPrincipal(identity).IsInRole(
                WindowsBuiltInRole.Administrator),
                "E_UI_ACCEPTANCE_ADMINISTRATOR_TOKEN_REFUSED");
        }
        _mode = Environment.GetEnvironmentVariable("RDC_EGUI_ACCEPTANCE_MODE") ?? "";
        Assert.IsTrue(_mode is "managed" or "standard",
            "E_UI_ACCEPTANCE_INSTALLED_MODE_REQUIRED");
        var expectedExecutable = Environment.GetEnvironmentVariable("RDC_EGUI_ACCEPTANCE_EXE");
        Assert.IsFalse(string.IsNullOrWhiteSpace(expectedExecutable),
            "E_UI_ACCEPTANCE_INSTALLED_EXE_REQUIRED");
        Assert.IsTrue(File.Exists(expectedExecutable), "E_UI_ACCEPTANCE_INSTALLED_EXE_MISSING");

        var menu = Environment.GetFolderPath(_mode == "managed"
            ? Environment.SpecialFolder.CommonPrograms
            : Environment.SpecialFolder.Programs);
        var shortcut = Path.Combine(menu, _mode == "managed"
            ? "RDesktopCommander Managed Candidate - Settings.lnk"
            : "RDesktopCommander - Settings.lnk");
        Assert.IsTrue(File.Exists(shortcut), "E_UI_ACCEPTANCE_START_MENU_SHORTCUT_MISSING");

        // Let the Windows Shell resolve the real installed shortcut.
        _process = Process.Start(new ProcessStartInfo(shortcut) { UseShellExecute = true });
        Assert.IsNotNull(_process, "E_UI_ACCEPTANCE_SHORTCUT_LAUNCH_FAILED");
        _automation = new UIA3Automation();
        var application = Application.Attach(_process.Id);
        Assert.IsNotNull(application.GetMainWindow(_automation, TimeSpan.FromSeconds(20)),
            "E_UI_ACCEPTANCE_SHORTCUT_WINDOW_MISSING");
        _nativeWindowVerified = true;

        // The Shell may return the launched process before Windows has
        // populated its main module. Verify its executable after the real
        // UIA window exists, never canonicalize an empty path.
        _process.Refresh();
        var actualExecutable = _process.MainModule?.FileName;
        Assert.IsFalse(string.IsNullOrWhiteSpace(actualExecutable),
            "E_UI_ACCEPTANCE_SHORTCUT_IMAGE_NOT_OBSERVED");
        Assert.IsTrue(
            string.Equals(Path.GetFullPath(expectedExecutable),
                Path.GetFullPath(actualExecutable), StringComparison.OrdinalIgnoreCase),
            "E_UI_ACCEPTANCE_SHORTCUT_TARGET_MISMATCH");
        _controls = new NativeUiNavigation(_process.Id);
        var title = Retry.WhileNull(() =>
        {
            _process.Refresh();
            return string.IsNullOrWhiteSpace(_process.MainWindowTitle)
                ? null
                : _process.MainWindowTitle;
        }, timeout: TimeSpan.FromSeconds(10), interval: TimeSpan.FromMilliseconds(150));
        Assert.IsTrue(title.Success, "E_UI_ACCEPTANCE_WIN32_TITLE_MISSING");
        Assert.AreEqual("RDesktopCommander - Settings", title.Result);
    }

    [TestCleanup]
    public void CloseInstalledProduct()
    {
        try
        {
            if (_process is not null && !_process.HasExited)
            {
                if (!_nativeWindowVerified)
                {
                    // TestInitialize already failed. The app never reached
                    // an accepted native window; reap only the owned child.
                    _process.Kill(entireProcessTree: true);
                    Assert.IsTrue(_process.WaitForExit(10000),
                        "E_UI_ACCEPTANCE_FAILED_INIT_CHILD_REMAINS");
                }
                else
                {
                    if (!_process.CloseMainWindow())
                    {
                        _process.Kill(entireProcessTree: true);
                        Assert.Fail("E_UI_ACCEPTANCE_WIN32_CLOSE_UNAVAILABLE");
                    }
                    if (!_process.WaitForExit(10000))
                    {
                        _process.Kill(entireProcessTree: true);
                        Assert.Fail("E_UI_ACCEPTANCE_INSTALLED_WINDOW_DID_NOT_CLOSE");
                    }
                }
            }
        }
        finally
        {
            _automation?.Dispose();
            _process?.Dispose();
        }
    }

    [TestMethod]
    [TestCategory("InstalledShortcut")]
    public void StartMenuOpensSettingsAndCancellationDoesNotStartRemoval()
    {
        Assert.IsNotNull(_controls);
        _controls.Required("Tunnel");
        _controls.Activate("Computer Use");
        if (_mode == "managed")
        {
            _controls.Required("Local setup:");
            var state = Retry.WhileNull(
                () => new[] { "Not configured", "Prepared", "Service running" }
                    .FirstOrDefault(label => _controls.Find(label) is not null),
                timeout: TimeSpan.FromSeconds(10),
                interval: TimeSpan.FromMilliseconds(150));
            Assert.IsTrue(state.Success && state.Result is not null,
                "E_UI_ACCEPTANCE_MANAGED_STATE_NOT_VERIFIED");
            if (state.Result == "Not configured")
            {
                _controls.Activate("Prepare Computer Use");
                _controls.Required("Confirm local change");
                _controls.Activate("Cancel");
                _controls.Required("Not configured");
            }
            else if (state.Result == "Prepared")
            {
                _controls.Required("Find windows");
                _controls.Activate("Remove Computer Use");
                _controls.Required("Confirm local change");
                _controls.Activate("Cancel");
                _controls.Required("Prepared");
            }
            else
            {
                _controls.Required("Stop session");
                _controls.Required("A local service is running. Desktop access is not verified.");
            }
            if (state.Result != "Service running")
            {
                Assert.IsNull(_controls.Find("Confirm local change"),
                    "E_UI_ACCEPTANCE_CANCEL_MUST_CLOSE_MODAL");
            }
        }
        else
        {
            _controls.Required("Computer Use needs the managed Windows installation.");
            foreach (var action in new[] {
                "Prepare Computer Use", "Start approved session",
                "Stop session", "Remove Computer Use"
            })
            {
                Assert.IsNull(_controls.Find(action),
                    $"E_UI_ACCEPTANCE_STANDARD_INSTALL_MUST_NOT_OFFER: {action}");
            }
        }
        _controls.Activate("Diagnostics");
        _controls.Activate("Tunnel");
    }
    [TestMethod]
    [TestCategory("InstalledShortcut")]
    public void InstalledSettingsRefreshesAllTabsWithoutCreatingAuthorization()
    {
        Assert.IsNotNull(_controls);
        _controls.Required("Tunnel");
        _controls.Activate("Refresh");
        _controls.Activate("Diagnostics");

        var refreshReady = Retry.WhileNull(
            () => _controls.Find("Refresh") is { Current.IsEnabled: true } ? "ready" : null,
            timeout: TimeSpan.FromSeconds(20),
            interval: TimeSpan.FromMilliseconds(150));
        Assert.IsTrue(refreshReady.Success,
            "E_UI_ACCEPTANCE_INSTALLED_REFRESH_DISABLED");
        _controls.Activate("Refresh");
        _controls.Activate("Computer Use");
        var computerRefreshReady = Retry.WhileNull(
            () => _controls.Find("Refresh") is { Current.IsEnabled: true } ? "ready" : null,
            timeout: TimeSpan.FromSeconds(20),
            interval: TimeSpan.FromMilliseconds(150));
        Assert.IsTrue(computerRefreshReady.Success,
            "E_UI_ACCEPTANCE_COMPUTER_REFRESH_DISABLED");
        _controls.Activate("Refresh");

        if (_mode == "managed")
        {
            var state = Retry.WhileNull(
                () => new[] { "Not configured", "Prepared", "Service running" }
                    .FirstOrDefault(label => _controls.Find(label) is not null),
                timeout: TimeSpan.FromSeconds(20),
                interval: TimeSpan.FromMilliseconds(150));
            Assert.IsTrue(state.Success && state.Result is not null,
                "E_UI_ACCEPTANCE_MANAGED_REFRESH_STATE_UNVERIFIED");
            _controls.Required("Local setup:");
            Assert.IsNull(_controls.Find("Confirm local change"),
                "E_UI_ACCEPTANCE_REFRESH_MUST_NOT_OPEN_PRIVILEGED_CONFIRMATION");
        }
        else
        {
            _controls.Required("Computer Use needs the managed Windows installation.");
            foreach (var forbidden in new[]
            {
                "Prepare Computer Use", "Find windows", "Start approved session",
                "Stop session", "Remove Computer Use", "Confirm local change"
            })
            {
                Assert.IsNull(_controls.Find(forbidden),
                    $"E_UI_ACCEPTANCE_STANDARD_REFRESH_EXPOSED_CONTROL: {forbidden}");
            }
        }

        _controls.Activate("Diagnostics");
        _controls.Required("Refresh");
        _controls.Activate("Tunnel");
        _controls.Required("Refresh");
        // TestCleanup must still close the native HWND and observe the process exit.
    }

    [TestMethod]
    [TestCategory("InstalledShortcut")]
    public void InstalledNativeWindowMinimizesRestoresAndNavigatesWithoutLosingSettings()
    {
        Assert.IsNotNull(_process);
        Assert.IsNotNull(_controls);
        Assert.IsTrue(_nativeWindowVerified, "The installed shortcut must own a real HWND.");
        _process.Refresh();
        var handle = _process.MainWindowHandle;
        Assert.AreNotEqual(nint.Zero, handle, "E_UI_ACCEPTANCE_NATIVE_WINDOW_HANDLE_MISSING");
        var root = System.Windows.Automation.AutomationElement.FromHandle(handle);
        Assert.AreEqual(_process.Id, root.Current.ProcessId);
        Assert.IsTrue(root.TryGetCurrentPattern(
            System.Windows.Automation.WindowPattern.Pattern, out var pattern),
            "E_UI_ACCEPTANCE_NATIVE_WINDOW_PATTERN_MISSING");
        var window = (System.Windows.Automation.WindowPattern)pattern;
        Assert.IsTrue(window.Current.CanMinimize, "E_UI_ACCEPTANCE_NATIVE_WINDOW_MINIMIZE_UNAVAILABLE");
        Assert.IsTrue(window.Current.CanMaximize, "E_UI_ACCEPTANCE_NATIVE_WINDOW_MAXIMIZE_UNAVAILABLE");

        void RequireState(System.Windows.Automation.WindowVisualState desired, string code)
        {
            var observed = Retry.WhileNull(
                () => window.Current.WindowVisualState == desired ? "observed" : null,
                timeout: TimeSpan.FromSeconds(8),
                interval: TimeSpan.FromMilliseconds(150));
            Assert.IsTrue(observed.Success, code);
        }

        window.SetWindowVisualState(System.Windows.Automation.WindowVisualState.Minimized);
        RequireState(System.Windows.Automation.WindowVisualState.Minimized,
            "E_UI_ACCEPTANCE_NATIVE_MINIMIZE_NOT_OBSERVED");
        window.SetWindowVisualState(System.Windows.Automation.WindowVisualState.Normal);
        RequireState(System.Windows.Automation.WindowVisualState.Normal,
            "E_UI_ACCEPTANCE_NATIVE_RESTORE_NOT_OBSERVED");
        window.SetWindowVisualState(System.Windows.Automation.WindowVisualState.Maximized);
        RequireState(System.Windows.Automation.WindowVisualState.Maximized,
            "E_UI_ACCEPTANCE_NATIVE_MAXIMIZE_NOT_OBSERVED");
        window.SetWindowVisualState(System.Windows.Automation.WindowVisualState.Normal);
        RequireState(System.Windows.Automation.WindowVisualState.Normal,
            "E_UI_ACCEPTANCE_NATIVE_FINAL_RESTORE_NOT_OBSERVED");

        // Real provider navigation must survive native WindowPattern changes.
        _controls.Activate("Computer Use");
        _controls.Activate("Diagnostics");
        _controls.Required("Refresh");
        _controls.Activate("Tunnel");
        _controls.Required("Refresh");
        Assert.IsFalse(_process.HasExited,
            "Native window state changes must not terminate installed Settings.");
        // TestCleanup verifies a real Win32 close and the terminal process exit.
    }

    [TestMethod]
    [TestCategory("InstalledShortcut")]
    public void InstalledSettingsCancellationSurvivesRealShortcutRelaunch()
    {
        Assert.IsNotNull(_controls);
        Assert.IsNotNull(_process);
        Assert.IsNotNull(_automation);
        _controls.Activate("Computer Use");

        string? initialState = null;
        if (_mode == "managed")
        {
            var observed = Retry.WhileNull(
                () => new[] { "Not configured", "Prepared", "Service running" }
                    .FirstOrDefault(label => _controls.Find(label) is not null),
                timeout: TimeSpan.FromSeconds(20),
                interval: TimeSpan.FromMilliseconds(150));
            Assert.IsTrue(observed.Success && observed.Result is not null,
                "E_UI_ACCEPTANCE_RESTART_INITIAL_STATE_UNVERIFIED");
            initialState = observed.Result;
            // Cancel the state-appropriate administrative action in all
            // observed states, including STOP when services are running.
            var action = initialState switch
            {
                "Not configured" => "Prepare Computer Use",
                "Prepared" => "Remove Computer Use",
                "Service running" => "Stop session",
                _ => throw new AssertFailedException(
                    "E_UI_ACCEPTANCE_RESTART_UNSUPPORTED_STATE")
            };
            _controls.Activate(action);
            _controls.Required("Confirm local change");
            _controls.Activate("Cancel");
            Assert.IsNull(_controls.Find("Confirm local change"),
                "E_UI_ACCEPTANCE_RESTART_CANCEL_MODAL_REMAINS");
        }
        else
        {
            _controls.Required("Computer Use needs the managed Windows installation.");
            Assert.IsNull(_controls.Find("Prepare Computer Use"));
            Assert.IsNull(_controls.Find("Remove Computer Use"));
        }

        _controls.Activate("Diagnostics");
        _controls.Activate("Tunnel");
        Assert.IsTrue(_process.CloseMainWindow(),
            "E_UI_ACCEPTANCE_RESTART_FIRST_WINDOW_DID_NOT_CLOSE");
        Assert.IsTrue(_process.WaitForExit(10000),
            "E_UI_ACCEPTANCE_RESTART_FIRST_PROCESS_DID_NOT_EXIT");
        _process.Dispose();
        _process = null;
        _nativeWindowVerified = false;

        var menu = Environment.GetFolderPath(_mode == "managed"
            ? Environment.SpecialFolder.CommonPrograms
            : Environment.SpecialFolder.Programs);
        var shortcut = Path.Combine(menu, _mode == "managed"
            ? "RDesktopCommander Managed Candidate - Settings.lnk"
            : "RDesktopCommander - Settings.lnk");
        Assert.IsTrue(File.Exists(shortcut), "E_UI_ACCEPTANCE_RESTART_SHORTCUT_MISSING");
        _process = Process.Start(new ProcessStartInfo(shortcut) { UseShellExecute = true });
        Assert.IsNotNull(_process, "E_UI_ACCEPTANCE_RESTART_SHELL_LAUNCH_FAILED");
        var application = Application.Attach(_process.Id);
        Assert.IsNotNull(application.GetMainWindow(_automation, TimeSpan.FromSeconds(20)),
            "E_UI_ACCEPTANCE_RESTART_NATIVE_WINDOW_MISSING");
        _nativeWindowVerified = true;
        _process.Refresh();

        var expectedExecutable = Environment.GetEnvironmentVariable("RDC_EGUI_ACCEPTANCE_EXE");
        Assert.IsFalse(string.IsNullOrWhiteSpace(expectedExecutable),
            "E_UI_ACCEPTANCE_RESTART_EXPECTED_IMAGE_MISSING");
        var actualExecutable = _process.MainModule?.FileName;
        Assert.IsFalse(string.IsNullOrWhiteSpace(actualExecutable),
            "E_UI_ACCEPTANCE_RESTART_ACTUAL_IMAGE_MISSING");
        Assert.IsTrue(string.Equals(Path.GetFullPath(expectedExecutable),
            Path.GetFullPath(actualExecutable), StringComparison.OrdinalIgnoreCase),
            "E_UI_ACCEPTANCE_RESTART_SHORTCUT_IMAGE_CHANGED");

        _controls = new NativeUiNavigation(_process.Id);
        _controls.Required("Tunnel");
        _controls.Activate("Computer Use");
        Assert.IsNull(_controls.Find("Confirm local change"),
            "E_UI_ACCEPTANCE_CANCEL_MUST_NOT_SURVIVE_RESTART");
        if (_mode == "managed")
        {
            Assert.IsNotNull(initialState);
            _controls.Required("Local setup:");
            _controls.Required(initialState);
        }
        else
        {
            _controls.Required("Computer Use needs the managed Windows installation.");
            foreach (var action in new[]
            {
                "Prepare Computer Use", "Find windows", "Start approved session",
                "Stop session", "Remove Computer Use", "Confirm local change"
            })
            {
                Assert.IsNull(_controls.Find(action),
                    $"E_UI_ACCEPTANCE_RESTART_STANDARD_EXPOSED_PRIVILEGED_ACTION: {action}");
            }
        }

        _controls.Activate("Diagnostics");
        _controls.Required("Refresh");
        _controls.Activate("Tunnel");
        // TestCleanup closes this second native HWND and verifies process exit.
    }
    [TestMethod]
    [TestCategory("InstalledShortcut")]
    public void InstalledThemePersistsAcrossNativeWindowRelaunchAndReset()
    {
        Assert.IsNotNull(_controls);
        Assert.IsNotNull(_process);
        Assert.IsNotNull(_automation);
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var configuredLocalAppData = Environment.GetEnvironmentVariable("LOCALAPPDATA");
        Assert.IsFalse(string.IsNullOrWhiteSpace(localAppData), "E_UI_THEME_OS_PROFILE_MISSING");
        Assert.IsFalse(string.IsNullOrWhiteSpace(configuredLocalAppData), "E_UI_THEME_ENV_PROFILE_MISSING");
        Assert.IsTrue(string.Equals(Path.GetFullPath(localAppData),
            Path.GetFullPath(configuredLocalAppData), StringComparison.OrdinalIgnoreCase),
            "E_UI_THEME_OS_PROFILE_MISMATCH");
        var preference = Path.Combine(localAppData, "RDesktopCommander", "appearance-v1.json");
        Assert.IsFalse(File.Exists(preference), "E_UI_THEME_PREEXISTING_PREFERENCE_REFUSED");

        void ExpectSavedTheme(string label, string value)
        {
            Assert.IsNotNull(_controls);
            var result = Retry.WhileNull(() =>
            {
                if (_controls.Find("Selected theme: " + label) is null ||
                    !File.Exists(preference))
                {
                    return null;
                }
                return JsonSerializer.Deserialize<string>(File.ReadAllText(preference)) == value
                    ? "observed" : null;
            }, timeout: TimeSpan.FromSeconds(10), interval: TimeSpan.FromMilliseconds(150));
            Assert.IsTrue(result.Success, "E_UI_THEME_PERSISTENCE_MISMATCH_" + label);
        }

        _controls.Activate("Appearance");
        _controls.Required("Selected theme: System");
        _controls.Activate("Light");
        ExpectSavedTheme("Light", "light");
        _controls.Activate("Diagnostics");
        _controls.Activate("Appearance");
        ExpectSavedTheme("Light", "light");
        _controls.Activate("Close window");
        Assert.IsTrue(_process.WaitForExit(10000), "E_UI_THEME_NATIVE_CLOSE_DID_NOT_EXIT");
        _process.Dispose();
        _process = null;
        _nativeWindowVerified = false;

        var menu = Environment.GetFolderPath(_mode == "managed"
            ? Environment.SpecialFolder.CommonPrograms
            : Environment.SpecialFolder.Programs);
        var shortcut = Path.Combine(menu, _mode == "managed"
            ? "RDesktopCommander Managed Candidate - Settings.lnk"
            : "RDesktopCommander - Settings.lnk");
        Assert.IsTrue(File.Exists(shortcut), "E_UI_THEME_INSTALLED_SHORTCUT_MISSING");
        _process = Process.Start(new ProcessStartInfo(shortcut) { UseShellExecute = true });
        Assert.IsNotNull(_process, "E_UI_THEME_SHORTCUT_RELAUNCH_FAILED");
        var restarted = Application.Attach(_process.Id);
        Assert.IsNotNull(restarted.GetMainWindow(_automation, TimeSpan.FromSeconds(20)),
            "E_UI_THEME_RELAUNCH_NATIVE_WINDOW_MISSING");
        _nativeWindowVerified = true;
        _process.Refresh();
        var expectedExecutable = Environment.GetEnvironmentVariable("RDC_EGUI_ACCEPTANCE_EXE");
        Assert.IsFalse(string.IsNullOrWhiteSpace(expectedExecutable));
        Assert.IsTrue(string.Equals(Path.GetFullPath(expectedExecutable),
            Path.GetFullPath(_process.MainModule?.FileName ?? string.Empty),
            StringComparison.OrdinalIgnoreCase), "E_UI_THEME_RELAUNCH_IMAGE_MISMATCH");
        _controls = new NativeUiNavigation(_process.Id);
        _controls.Activate("Appearance");
        ExpectSavedTheme("Light", "light");
        _controls.Activate("Dark");
        ExpectSavedTheme("Dark", "dark");
        _controls.Activate("Use system theme");
        ExpectSavedTheme("System", "system");
        _controls.Activate("Reset appearance");
        _controls.Required("Selected theme: System");
        var reset = Retry.WhileNull(() =>
            !File.Exists(preference) ? "removed" : null,
            timeout: TimeSpan.FromSeconds(10),
            interval: TimeSpan.FromMilliseconds(150));
        Assert.IsTrue(reset.Success, "E_UI_THEME_RESET_LEFT_PREFERENCE");
        _controls.Activate("Close window");
        Assert.IsTrue(_process.WaitForExit(10000), "E_UI_THEME_FINAL_CLOSE_DID_NOT_EXIT");
    }

}
