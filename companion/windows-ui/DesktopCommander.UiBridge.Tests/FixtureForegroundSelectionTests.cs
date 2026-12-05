using Microsoft.VisualStudio.TestTools.UnitTesting;

[TestClass]
public class FixtureForegroundSelectionTests
{
    [TestMethod]
    public void ActivationTransitionNullDoesNotLoseLaterNativeForegroundEvent()
    {
        var selection = new ForegroundSelection();
        int publications = 0;
        nint window = 42;
        nint foreground = 0;
        Assert.IsFalse(selection.TryPublish(window, true, () => foreground, () => publications++));
        foreground = window;
        Assert.IsTrue(selection.TryPublish(window, true, () => foreground, () => publications++));
        Assert.IsFalse(selection.TryPublish(window, true, () => foreground, () => publications++));
        Assert.AreEqual(1, publications);
    }

    [TestMethod]
    public void BackgroundOrInvisibleWindowCannotPublish()
    {
        var selection = new ForegroundSelection();
        Assert.IsFalse(selection.TryPublish(42, true, () => 43, () => Assert.Fail()));
        Assert.IsFalse(selection.TryPublish(42, false, () => 42, () => Assert.Fail()));
        Assert.IsFalse(selection.TryPublish(0, true, () => 0, () => Assert.Fail()));
    }
}
