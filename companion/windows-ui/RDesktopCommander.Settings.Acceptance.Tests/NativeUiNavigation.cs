using System.Diagnostics;
using System.Windows.Automation;
using FlaUI.Core.Tools;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace RDesktopCommander.Settings.Acceptance.Tests;

/// <summary>
/// Uses the first-party Windows UI Automation client against a real egui
/// process. Only provider-advertised semantic actions are permitted.
/// </summary>
internal sealed class NativeUiNavigation
{
    private readonly int _processId;

    public NativeUiNavigation(int processId)
    {
        Assert.IsTrue(processId > 0, "E_UI_ACCEPTANCE_PROCESS_ID_INVALID");
        _processId = processId;
    }

    public AutomationElement? Find(string name)
    {
        using var process = Process.GetProcessById(_processId);
        process.Refresh();
        Assert.IsTrue(process.MainWindowHandle != IntPtr.Zero,
            "E_UI_ACCEPTANCE_NATIVE_WINDOW_UNAVAILABLE");
        var root = AutomationElement.FromHandle(process.MainWindowHandle);
        Assert.IsNotNull(root, "E_UI_ACCEPTANCE_NATIVE_PROVIDER_UNAVAILABLE");
        return root.FindFirst(
            TreeScope.Descendants,
            new PropertyCondition(AutomationElement.NameProperty, name));
    }

    public AutomationElement Required(string name)
    {
        var found = Retry.WhileNull(
            () => Find(name),
            timeout: TimeSpan.FromSeconds(10),
            interval: TimeSpan.FromMilliseconds(150));
        if (!found.Success || found.Result is null)
        {
            ReportKnownScreenState();
        }
        Assert.IsTrue(found.Success && found.Result is not null,
            $"E_UI_ACCEPTANCE_NATIVE_ELEMENT_MISSING: {name}");
        return found.Result!;
    }

    private void ReportKnownScreenState()
    {
        try
        {
            using var process = Process.GetProcessById(_processId);
            process.Refresh();
            if (process.MainWindowHandle == IntPtr.Zero)
            {
                Console.Error.WriteLine("E_UIA_EXPECTED_VIEW_WINDOW_UNAVAILABLE");
                return;
            }
            var root = AutomationElement.FromHandle(process.MainWindowHandle);
            var nodes = root.FindAll(TreeScope.Descendants, Condition.TrueCondition);
            // Only static, reviewed labels leave the test runner. Never emit
            // the actual UI tree, credentials or mutable user-entered text.
            var expectedNames = new[] {
                "Tunnel", "Computer Use", "Diagnostics", "Refresh",
                "Installation layout not found.", "Checking tunnel...",
                "Computer Use needs the managed Windows installation.",
                "Status unavailable", "No eligible windows found in this session."
            };
            var present = expectedNames
                .Select((label, index) => new { label, index })
                .Where(item => nodes.Cast<AutomationElement>()
                    .Any(node => node.Current.Name == item.label))
                .Select(item => item.index)
                .ToArray();
            Console.Error.WriteLine(
                $"E_UIA_EXPECTED_VIEW_NODES={nodes.Count} FLAGS={string.Join(",", present)}");
        }
        catch (Exception diagnostic)
        {
            Console.Error.WriteLine($"E_UIA_EXPECTED_VIEW_DIAG_UNAVAILABLE={diagnostic.GetType().Name}");
        }
    }

    public void Activate(string name)
    {
        var control = Required(name);
        if (control.TryGetCurrentPattern(InvokePattern.Pattern, out var invoke))
        {
            ((InvokePattern)invoke).Invoke();
            return;
        }
        if (control.TryGetCurrentPattern(TogglePattern.Pattern, out var toggle))
        {
            ((TogglePattern)toggle).Toggle();
            return;
        }
        if (control.TryGetCurrentPattern(SelectionItemPattern.Pattern, out var selection))
        {
            ((SelectionItemPattern)selection).Select();
            return;
        }
        // Only named, first-party UIA metadata. No screen capture or
        // coordinate-based input on an unsupported accessible role.
        var supported = string.Join(",",
            control.GetSupportedPatterns().Select(pattern => pattern.ProgrammaticName));
        Console.Error.WriteLine(
            $"E_UI_ACCEPTANCE_UNSUPPORTED_NATIVE_ROLE={control.Current.ControlType.ProgrammaticName} PATTERNS={supported}");
        Assert.Fail($"E_UI_ACCEPTANCE_NO_SEMANTIC_ACTION: {name}");
    }
}
