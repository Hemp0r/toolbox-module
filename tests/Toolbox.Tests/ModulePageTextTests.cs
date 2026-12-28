namespace Toolbox.Tests;

/// <summary>Ohne diese Prüfung fände die über die Übersetzungen der Seiten vielleicht gar keine und wäre trotzdem grün.</summary>
public sealed class ModulePageTextTests
{
    [Fact]
    public void Every_module_translates_its_page()
    {
        var folder = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(folder, "Toolbox.slnx")))
            folder = Path.GetDirectoryName(folder)!;
        var modules = Directory.GetDirectories(Path.Combine(folder, "src"));

        Assert.NotEmpty(modules);
        Assert.All(modules, module => Assert.True(File.Exists(Path.Combine(module, "web", "texte.js")), module));
    }
}
