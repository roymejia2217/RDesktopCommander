using System.Diagnostics;
using FlaUI.Core;
using FlaUI.Core.AutomationElements;
using FlaUI.Core.Tools;
using FlaUI.UIA3;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace RDesktopCommander.Settings.Acceptance.Tests;

/// <summary>
/// Real Windows UI Automation 3 acceptance of the eframe/egui executable.
/// Launches the actual product, never a mock UI or browser imitation.
/// No service setup, elevation, or synthetic Windows consent.
/// Run exclusively in an independently reviewed interactive Windows lab.
/// </summary>
[STATestClass]
[DoNotParallelize]
public sealed class SettingsJourneyTests
{
    private Application? _application;
    private UIA3Automation? _automation;
    private Window? _window;

    [TestInitialize]
    public void OpenProduct()
    {
        Assert.IsTrue(Environment.UserInteractive && Process.GetCurrentProcess().SessionId > 0,
            "E_UI_ACCEPTANCE_INTERACTIVE_DESKTOP_REQUIRED: UIA tests must not run in Session 0.");
        var executable = Environment.GetEnvironmentVariable("RDC_EGUI_ACCEPTANCE_EXE");
        Assert.IsFalse(string.IsNullOrWhiteSpace(executable),
            "E_UI_ACCEPTANCE_EXE_REQUIRED: provide the reviewed product executable.");
        Assert.IsTrue(File.Exists(executable), "E_UI_ACCEPTANCE_PRODUCT_MISSING");

        Assert.AreEqual("source",
            Environment.GetEnvironmentVariable("RDC_EGUI_ACCEPTANCE_MODE"),
            "E_UI_ACCEPTANCE_SOURCE_MODE_REQUIRED");
        _application = Application.Launch(executable);
        _automation = new UIA3Automation();
        _window = _application.GetMainWindow(_automation, TimeSpan.FromSeconds(20));
        Assert.IsNotNull(_window, "E_UI_ACCEPTANCE_MAIN_WINDOW_MISSING");
        using var nativeTitle = Process.GetProcessById(_application!.ProcessId);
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
    public void CloseProduct()
    {
        try
        {
            if (_application is not null && !_application.HasExited)
            {
                using var native = Process.GetProcessById(_application.ProcessId);
                if (!native.CloseMainWindow())
                {
                    native.Kill(entireProcessTree: true);
                    Assert.Fail("E_UI_ACCEPTANCE_WIN32_CLOSE_UNAVAILABLE");
                }
                if (!native.WaitForExit(5000))
                {
                    native.Kill(entireProcessTree: true);
                    Assert.Fail("E_UI_ACCEPTANCE_CLOSE_DID_NOT_EXIT");
                }
            }
        }
        finally
        {
            _automation?.Dispose();
        }
    }

    private AutomationElement Named(string text)
    {
        Assert.IsNotNull(_window);
        var found = Retry.WhileNull(
            () => _window.FindFirstDescendant(cf => cf.ByName(text)),
            timeout: TimeSpan.FromSeconds(10),
            interval: TimeSpan.FromMilliseconds(150));
        if (!found.Success)
        {
            try
            {
                var items = _window.FindAllDescendants();
                Console.Error.WriteLine($"E_UIA3_TREE_DIAGNOSTIC_COUNT={items.Length}; ROOT={_window.Name}");
                foreach (var item in items.Take(48))
                {
                    Console.Error.WriteLine($"E_UIA3_NODE type={item.ControlType} name={item.Name}");
                }
            }
            catch (Exception diagnostic)
            {
                Console.Error.WriteLine($"E_UIA3_TREE_DIAGNOSTIC_UNAVAILABLE={diagnostic.GetType().Name}");
            }
            try
            {
                // Independent, first-party Windows UI Automation client. This
                // distinguishes a missing AccessKit provider from a FlaUI
                // enumeration issue without synthesizing any UI interaction.
                using var process = Process.GetProcessById(_application!.ProcessId);
                process.Refresh();
                var handle = process.MainWindowHandle;
                if (handle == IntPtr.Zero)
                {
                    Console.Error.WriteLine("E_NATIVE_UIA_MAIN_WINDOW_MISSING");
                }
                else
                {
                    var nativeRoot = System.Windows.Automation.AutomationElement.FromHandle(handle);
                    var nodes = nativeRoot.FindAll(
                        System.Windows.Automation.TreeScope.Descendants,
                        System.Windows.Automation.Condition.TrueCondition);
                    var tunnel = false;
                    var computerUse = false;
                    var diagnostics = false;
                    for (var index = 0; index < nodes.Count; index++)
                    {
                        var label = nodes[index].Current.Name;
                        tunnel |= label == "Tunnel";
                        computerUse |= label == "Computer Use";
                        diagnostics |= label == "Diagnostics";
                    }
                    Console.Error.WriteLine(
                        $"E_NATIVE_UIA_COUNT={nodes.Count} TUNNEL={tunnel} COMPUTER_USE={computerUse} DIAGNOSTICS={diagnostics}");
                }
            }
            catch (Exception diagnostic)
            {
                Console.Error.WriteLine($"E_NATIVE_UIA_DIAGNOSTIC_UNAVAILABLE={diagnostic.GetType().Name}");
            }
        }
        Assert.IsTrue(found.Success, $"E_UI_ACCEPTANCE_ELEMENT_MISSING: {text}");
        Assert.IsNotNull(found.Result);
        return found.Result;
    }

    [TestMethod]
    [TestCategory("SourceNavigation")]
    public void NativeSettingsNavigatesTunnelComputerUseDiagnosticsAndCloses()
    {
        // Real AccessKit / UIA3 element lookup; no pixel-coordinate scripts.
        Named("Tunnel");
        Named("Computer Use");
        Named("Diagnostics");
        Named("Refresh");

        Named("Computer Use").Click();
        Named("Computer Use needs the managed Windows installation.");
        Assert.IsNull(_window!.FindFirstDescendant(cf => cf.ByName("Prepare Computer Use")),
            "A source UI must never offer privileged setup.");
        Assert.IsNull(_window!.FindFirstDescendant(cf => cf.ByName("Remove Computer Use")),
            "A source UI must never offer privileged retirement.");
        Assert.IsNull(_window.FindFirstDescendant(cf => cf.ByName("Start approved session")),
            "A source UI cannot start a protected desktop session.");
        Assert.IsNull(_window.FindFirstDescendant(cf => cf.ByName("Stop session")),
            "A source UI cannot revoke a session it cannot own.");
        Named("Tunnel").Click();
        Named("Installation layout not found.");
        Named("Diagnostics").Click();
        Named("Installation layout not found."); Named("Computer Use").Click();
        Named("Tunnel").Click();

        // TestCleanup closes the actual process and verifies termination.
    }
}