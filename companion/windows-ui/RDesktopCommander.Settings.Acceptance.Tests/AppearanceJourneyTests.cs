using System.Diagnostics;
using System.Text.Json;
using FlaUI.Core;
using FlaUI.Core.Tools;
using FlaUI.UIA3;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace RDesktopCommander.Settings.Acceptance.Tests;

/// <summary>
/// Real Windows UI Automation, real application processes and an isolated
/// visual preference directory. No runtime configuration or host theme is changed.
/// </summary>
[STATestClass]
[DoNotParallelize]
public sealed class AppearanceJourneyTests
{
    private Process? _process;
    private UIA3Automation? _automation;
    private string? _profile;

    [TestInitialize]
    public void PrepareIsolatedProfile()
    {
        Assert.IsTrue(Environment.UserInteractive && Process.GetCurrentProcess().SessionId > 0,
            "E_UI_APPEARANCE_INTERACTIVE_DESKTOP_REQUIRED");
        Assert.AreEqual("source", Environment.GetEnvironmentVariable("RDC_EGUI_ACCEPTANCE_MODE"));
        _profile = Directory.CreateTempSubdirectory("rdc-appearance-").FullName;
        _automation = new UIA3Automation();
    }

    private NativeUiNavigation OpenAppearance()
    {
        Assert.IsNotNull(_profile);
        Assert.IsNotNull(_automation);
        var executable = Environment.GetEnvironmentVariable("RDC_EGUI_ACCEPTANCE_EXE");
        Assert.IsFalse(string.IsNullOrWhiteSpace(executable));
        Assert.IsTrue(File.Exists(executable));
        Assert.IsNull(_process, "Previous product process must have exited");
        var info = new ProcessStartInfo(executable) { UseShellExecute = false };
        info.Environment["LOCALAPPDATA"] = _profile;
        _process = Process.Start(info);
        Assert.IsNotNull(_process, "E_UI_APPEARANCE_PROCESS_START_FAILED");
        var application = Application.Attach(_process.Id);
        Assert.IsNotNull(application.GetMainWindow(_automation, TimeSpan.FromSeconds(20)),
            "E_UI_APPEARANCE_NATIVE_WINDOW_MISSING");
        var controls = new NativeUiNavigation(_process.Id);
        controls.Activate("Appearance");
        controls.Required("Choose a theme for this application.");
        return controls;
    }

    private string PreferencePath()
    {
        Assert.IsNotNull(_profile);
        return Path.Combine(_profile, "RDesktopCommander", "appearance-v1.json");
    }

    private void RequireSavedTheme(NativeUiNavigation controls, string name, string wire)
    {
        controls.Required("Selected theme: " + name);
        Assert.IsTrue(File.Exists(PreferencePath()), "E_UI_APPEARANCE_PREFERENCE_NOT_SAVED");
        Assert.AreEqual(wire, JsonSerializer.Deserialize<string>(File.ReadAllText(PreferencePath())));
    }

    private void CloseUsingApplicationControl(NativeUiNavigation controls)
    {
        Assert.IsNotNull(_process);
        controls.Required("Closing this window does not stop the runtime or revoke access.");
        controls.Activate("Close window");
        Assert.IsTrue(_process.WaitForExit(10000), "E_UI_APPEARANCE_CLOSE_DID_NOT_EXIT");
        _process.Dispose();
        _process = null;
    }

    [TestMethod]
    [TestCategory("SourceAppearance")]
    public void ThemeSelectionPersistsAcrossRealProcessRestartsAndReset()
    {
        var controls = OpenAppearance();
        controls.Required("Selected theme: System");
        Assert.IsFalse(File.Exists(PreferencePath()));

        controls.Activate("Light");
        RequireSavedTheme(controls, "Light", "light");
        CloseUsingApplicationControl(controls);

        controls = OpenAppearance();
        RequireSavedTheme(controls, "Light", "light");
        controls.Activate("Dark");
        RequireSavedTheme(controls, "Dark", "dark");
        CloseUsingApplicationControl(controls);

        controls = OpenAppearance();
        RequireSavedTheme(controls, "Dark", "dark");
        controls.Activate("Use system theme");
        RequireSavedTheme(controls, "System", "system");
        CloseUsingApplicationControl(controls);

        controls = OpenAppearance();
        RequireSavedTheme(controls, "System", "system");
        controls.Activate("Reset appearance");
        controls.Required("Selected theme: System");
        var reset = Retry.WhileNull(
            () => !File.Exists(PreferencePath()) ? "removed" : null,
            timeout: TimeSpan.FromSeconds(10), interval: TimeSpan.FromMilliseconds(150));
        Assert.IsTrue(reset.Success, "E_UI_APPEARANCE_RESET_LEFT_FILE");
        CloseUsingApplicationControl(controls);

        controls = OpenAppearance();
        controls.Required("Selected theme: System");
        Assert.IsFalse(File.Exists(PreferencePath()));
        CloseUsingApplicationControl(controls);
    }

    [TestCleanup]
    public void RemoveOwnedFixture()
    {
        try
        {
            if (_process is not null)
            {
                if (!_process.HasExited)
                {
                    _process.Kill(entireProcessTree: true);
                    Assert.IsTrue(_process.WaitForExit(10000), "E_UI_APPEARANCE_FIXTURE_REMAINS");
                }
                _process.Dispose();
            }
        }
        finally
        {
            _automation?.Dispose();
            if (_profile is not null && Directory.Exists(_profile))
            {
                Directory.Delete(_profile, recursive: true);
            }
        }
    }
}
