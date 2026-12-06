using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Text.Json;

// Non-release fixture; no application discovery or arbitrary action.
// Exit codes are a bounded test diagnosis, never raw exception details.
internal static class Program
{
    [DllImport("user32.dll")]
    private static extern nint GetForegroundWindow();

    private const uint EventSystemForeground = 3;
    private delegate void WinEventProc(nint hook, uint eventType, nint hwnd, int idObject, int idChild, uint threadId, uint eventTime);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern nint SetWinEventHook(uint eventMin, uint eventMax, nint module, WinEventProc callback, uint processId, uint threadId, uint flags);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool UnhookWinEvent(nint hook);

    [STAThread]
    private static int Main(string[] args)
    {
        if (args.Length is < 2 or > 3 || (args.Length == 3 && args[2] != "composed") ||
            args[0].Length != 32 ||
            args[0].Any(c => !char.IsAsciiHexDigitLower(c)) || args[0].All(c => c == '0'))
            return 10;
        if (!int.TryParse(args[1], System.Globalization.NumberStyles.None,
            System.Globalization.CultureInfo.InvariantCulture, out int activationSeconds) ||
            activationSeconds is < 20 or > 120)
            return 10;
        using var process = Process.GetCurrentProcess();
        if (!Environment.UserInteractive || process.SessionId == 0)
            return 11;
        var stage = 12;
        try
        {
            var prefix = @"Global\RDC-410-" + args[0];
            using var shown = args.Length == 3
                ? EventWaitHandleAcl.OpenExisting(prefix + "-shown", EventWaitHandleRights.Modify)
                : null;
            using var foregroundCheck = args.Length == 3
                ? EventWaitHandleAcl.OpenExisting(prefix + "-foreground-check", EventWaitHandleRights.Synchronize)
                : null;
            using var ready = EventWaitHandleAcl.OpenExisting(prefix + "-ready", EventWaitHandleRights.Modify);
            using var clicked = EventWaitHandleAcl.OpenExisting(prefix + "-clicked", EventWaitHandleRights.Modify);
            using var stop = EventWaitHandleAcl.OpenExisting(prefix + "-stop", EventWaitHandleRights.Synchronize);
            stage = 13;
            using var form = new Form { Text = "RDC SCM acceptance fixture", Width = 370, Height = 155 };
            var button = new Button { Text = "RDC SCM acceptance button", AccessibleName = "RDC SCM acceptance button", Width = 310, Height = 36, Left = 12, Top = 42 };
            form.Controls.Add(new Label { Text = "Select this window. Do not press the test button.", AutoSize = true, Left = 12, Top = 12 });
            form.Controls.Add(button);
            bool invoked = false;
            int startupFailure = 0;
            button.Click += (_, _) => { invoked = true; clicked.Set(); };
            var selection = new ForegroundSelection();
            bool observedNativeEvent = false;
            using var activationDeadline = new System.Windows.Forms.Timer { Interval = activationSeconds * 1000 };
            using var foregroundSettle = new System.Windows.Forms.Timer { Interval = 200 };
            using var timeout = new System.Windows.Forms.Timer { Interval = 90000 };
            timeout.Tick += (_, _) => form.Close();
            foregroundSettle.Tick += (_, _) =>
            {
                foregroundSettle.Stop();
                PublishWhenForeground();
            };
            activationDeadline.Tick += (_, _) =>
            {
                PublishWhenForeground();
                if (!selection.Published)
                {
                    startupFailure = observedNativeEvent ? 18 : 14;
                    form.Close();
                }
            };
            void WriteWindowWitness(string name)
            {
                var file = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "results", name));
                using var stream = new FileStream(file, FileMode.CreateNew, FileAccess.Write, FileShare.Read);
                JsonSerializer.Serialize(stream, new { session = process.SessionId, pid = process.Id,
                    hwnd = unchecked((ulong)form.Handle.ToInt64()), created = process.StartTime.ToFileTimeUtc() });
                stream.Flush(true);
            }
            void PublishWhenForeground()
            {
                if (form.IsDisposed || !form.IsHandleCreated) return;
                try
                {
                    selection.TryPublish(form.Handle, form.Visible, GetForegroundWindow, () =>
                    {
                        WriteWindowWitness("ready.json");
                        activationDeadline.Stop();
                        timeout.Start();
                        ready.Set();
                    });
                }
                catch { startupFailure = 15; form.Close(); }
            }
            // Shown can run before Windows finishes activation. Observe the
            // actual foreground transition on the UI message loop instead
            // of accepting a stale HWND or closing on the initial race.
            form.Activated += (_, _) =>
            {
                PublishWhenForeground();
                if (!selection.Published && !form.IsDisposed) form.BeginInvoke(PublishWhenForeground);
            };
            form.Shown += (_, _) =>
            {
                if (shown is not null)
                {
                    try { WriteWindowWitness("shown.json"); shown.Set(); }
                    catch { startupFailure = 15; form.Close(); return; }
                }
                if (!selection.Published) activationDeadline.Start();
                form.Activate();
                PublishWhenForeground();
                if (!selection.Published && !form.IsDisposed) form.BeginInvoke(PublishWhenForeground);
            };
            // Subscribe before showing the form. Only events from this fixture's
            // own process are observed; the live HWND is checked again.
            WinEventProc foregroundEvent = (_, eventType, hwnd, idObject, idChild, _, _) =>
            {
                if (eventType != EventSystemForeground || idObject != 0 || idChild != 0 ||
                    form.IsDisposed || !form.IsHandleCreated || hwnd != form.Handle) return;
                observedNativeEvent = true;
                PublishWhenForeground();
                if (!selection.Published && !form.IsDisposed) form.BeginInvoke(PublishWhenForeground);
            };
            nint hook = SetWinEventHook(EventSystemForeground, EventSystemForeground, 0,
                foregroundEvent, (uint)process.Id, 0, 0);
            if (hook == 0) return 17;
            var registration = ThreadPool.RegisterWaitForSingleObject(stop, (_, _) =>
            {
                try { form.BeginInvoke(form.Close); } catch (InvalidOperationException) { }
            }, null, (activationSeconds + 90) * 1000, true);
            RegisteredWaitHandle? foregroundRegistration = foregroundCheck is null ? null :
                ThreadPool.RegisterWaitForSingleObject(foregroundCheck, (_, timedOut) =>
                {
                    if (timedOut) return;
                    try { form.BeginInvoke(() => { if (!selection.Published) foregroundSettle.Start(); }); }
                    catch (InvalidOperationException) { }
                }, null, activationSeconds * 1000, true);
            try { Application.Run(form); }
            finally
            {
                foregroundRegistration?.Unregister(null);
                registration.Unregister(null);
                UnhookWinEvent(hook);
                GC.KeepAlive(foregroundEvent);
            }
            return startupFailure != 0 ? startupFailure : invoked ? 0 : 16;
        }
        catch { return stage; }
    }
}
