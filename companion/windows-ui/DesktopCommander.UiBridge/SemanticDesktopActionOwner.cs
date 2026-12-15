using System.Diagnostics;
using System.Runtime.InteropServices;

namespace DesktopCommander.UiBridge;

/// <summary>
/// Owns one independently issued, revocable interactive-desktop lease.
/// A fresh capture may bind a different foreground window in the same real
/// Windows session without another local window-consent prompt. Each capture
/// still creates a short-lived, window/process-pinned semantic generation.
/// This class cannot issue its own grant or attach to an arbitrary desktop.
/// </summary>
internal sealed partial class SemanticDesktopActionOwner : IDisposable
{
    private readonly Func<bool> _grantCurrent;
    private readonly TimeProvider _clock;
    private readonly int _session;
    private readonly int _thread = Environment.CurrentManagedThreadId;
    private SemanticWindowActionOwner? _windowOwner;
    private nint _window;
    private int _processId;
    private long _created;
    private int _revoked;
    private bool _disposed;
    private bool _uncertain;

    internal SemanticDesktopActionOwner(Func<bool> grantCurrent, TimeProvider clock)
    {
        _grantCurrent = grantCurrent;
        _clock = clock;
        using var process = Process.GetCurrentProcess();
        _session = process.SessionId;
    }

    internal SemanticActionProtocol CreateProtocol() => new(Capture, Execute);

    internal SnapshotDto Capture(BridgeRequest request, CancellationToken cancellation)
    {
        RequireWorker();
        cancellation.ThrowIfCancellationRequested();
        if (_uncertain || !DesktopCurrent())
        {
            Revoke();
            throw new InvalidOperationException("No live issued desktop lease.");
        }

        var hwnd = NativeMethods.GetForegroundWindow();
        if (hwnd == nint.Zero || !NativeMethods.IsWindowVisible(hwnd) ||
            NativeMethods.GetWindowThreadProcessId(hwnd, out var pid) == 0 ||
            pid is 0 or > int.MaxValue)
        {
            DropForeground();
            throw new DesktopSurfaceUnavailableException();
        }

        // A new kernel process HANDLE and creation timestamp prevent a PID or
        // reused HWND from silently inheriting a previous snapshot generation.
        Process? observed = null;
        try
        {
            observed = Process.GetProcessById((int)pid);
            if (observed.HasExited || observed.SessionId != _session)
                throw new InvalidOperationException("Foreground process is not in the issued session.");
            var created = observed.StartTime.ToFileTimeUtc();
            if (_windowOwner is null || _window != hwnd || _processId != (int)pid || _created != created)
            {
                // Revoke old element handles before switching applications.
                DropForeground();
                var next = new SemanticWindowActionOwner(observed, hwnd, DesktopCurrent, _clock,
                    DesktopCurrent);
                observed = null; // The selected owner now holds this process handle.
                _windowOwner = next;
                _window = hwnd;
                _processId = (int)pid;
                _created = created;
            }
            var activeOwner = _windowOwner ??
                throw new InvalidOperationException("No current issued UIA root.");
            try
            {
                var capture = activeOwner.Capture(request, cancellation);
                if (!DesktopCurrent())
                {
                    Revoke();
                    throw new InvalidOperationException("The desktop lease was revoked during capture.");
                }
                return capture;
            }
            catch
            {
                // Inspection failures may detach the UIA root. Invalidate all
                // references; a later inspect can bind the newly live root.
                // This is never an automatic action retry.
                DropForeground();
                throw;
            }
        }
        finally
        {
            observed?.Dispose();
        }
    }

    private void DropForeground()
    {
        // A missing/changed foreground must invalidate all element handles
        // from the last visible app, even when the lease remains usable.
        _windowOwner?.Dispose();
        _windowOwner = null;
        _window = nint.Zero;
        _processId = 0;
        _created = 0;
    }

    internal SemanticActionStatus Execute(SemanticActionRequest request, CancellationToken cancellation)
    {
        RequireWorker();
        if (_uncertain) return SemanticActionStatus.OutcomeUnknown;
        if (!DesktopCurrent())
        {
            Revoke();
            return SemanticActionStatus.Denied;
        }
        if (_windowOwner is null) return SemanticActionStatus.Denied;
        var result = _windowOwner.Execute(request, cancellation);
        if (result == SemanticActionStatus.OutcomeUnknown)
        {
            // An unconfirmed UIA effect is terminal for this desktop lease.
            // A new foreground snapshot must never bypass uncertain custody.
            _uncertain = true;
            _windowOwner.Revoke();
        }
        return result;
    }

    internal void Revoke()
    {
        Interlocked.Exchange(ref _revoked, 1);
        _windowOwner?.Revoke();
    }

    private bool DesktopCurrent()
    {
        if (_disposed || Volatile.Read(ref _revoked) != 0 || !Environment.UserInteractive || _session == 0)
            return false;
        try
        {
            using var current = Process.GetCurrentProcess();
            return current.SessionId == _session && _grantCurrent() && Volatile.Read(ref _revoked) == 0;
        }
        catch { return false; }
    }

    private void RequireWorker()
    {
        if (_disposed || _thread != Environment.CurrentManagedThreadId)
            throw new InvalidOperationException("Desktop owner must remain on its issued UIA worker.");
    }

    public void Dispose()
    {
        if (_disposed) return;
        RequireWorker();
        Revoke();
        _disposed = true;
        _windowOwner?.Dispose();
        _windowOwner = null;
    }

    private static partial class NativeMethods
    {
        [LibraryImport("user32.dll")]
        internal static partial nint GetForegroundWindow();

        [LibraryImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool IsWindowVisible(nint window);

        [LibraryImport("user32.dll")]
        internal static partial uint GetWindowThreadProcessId(nint window, out uint processId);
    }
}
