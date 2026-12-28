global using static Toolbox.Tests.EnglishTexts;
using Toolbox.Texts;

namespace Toolbox.Tests;

/// <summary>Für Klassen aus Modulen, die hier noch einmal übersetzt sind: Ihre Texte erscheinen so, wie sie im Code stehen.</summary>
internal static class EnglishTexts
{
    public static Text T(FormattableString text) => Text.Verbatim(FormattableString.Invariant(text));
}
