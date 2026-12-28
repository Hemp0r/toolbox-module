# Wie testen.sh aus der Toolbox alle Tests hier aufteilt. Der letzte Teil je Projekt ist immer "alles andere".
alles() {
    local kern=Toolbox.Tests browser=Toolbox.Browser.Tests
    teil "Bilder" $kern --max-threads 3 --filter-class "$kern.Bilder*"
    teil "Dokumente" $kern --max-threads 3 --filter-class "$kern.Dokumente*"
    teil "Rest" $kern --max-threads 3 --filter-not-class "$kern.Bilder*" --filter-not-class "$kern.Dokumente*"
    teil "Browser D" $browser --filter-class "$browser.D*"
    teil "Browser Rest" $browser --filter-not-class "$browser.D*"
}
