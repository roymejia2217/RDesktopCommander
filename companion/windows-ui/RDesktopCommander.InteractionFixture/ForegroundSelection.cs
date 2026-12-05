// Nonrelease fixture: only publish a live, visible, exact foreground HWND.
internal sealed class ForegroundSelection
{
    public bool Published { get; private set; }

    public bool TryPublish(nint expected, bool visible, Func<nint> foreground, Action publish)
    {
        if (Published || !visible || expected == 0 || foreground() != expected)
            return false;
        Published = true;
        publish();
        return true;
    }
}
