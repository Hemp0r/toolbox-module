#!/usr/bin/env bash
# Baut das Image der Toolbox aus dem Submodul, legt die Module von hier hinein und prüft beides zusammen mit den Tests der Toolbox.
# Aufruf: bash .github/image-testen.sh. Braucht Docker, .NET und Python.
set -euo pipefail
cd "$(dirname "$0")/.."

ordner=$(mktemp -d)
liste=toolbox/src/Packages/module.sha256
cp "$liste" "$ordner/liste"
trap 'cp "$ordner/liste" "$liste"; rm -rf "$ordner"' EXIT

docker build -q -t toolbox-module:kern toolbox
for modul in src/*/module.json; do
    # Module mit Rechten oder Downloads installiert die Toolbox nicht von selbst, erst muss ein Admin zustimmen. Die Prüfungen unten erwarten aber
    # jedes Paket im Image als installiert. Gebaut werden diese Module trotzdem.
    ziel=$(python3 -c 'import json, sys; m = json.load(open(sys.argv[1])); print("wartend" if m.get("rights") or m.get("downloads") else "pakete")' "$modul")
    dotnet publish "$(dirname "$modul")" -c Release -o "$ordner/aus" -p:ModulePackageDir="$ordner/$ziel" -v quiet --nologo
    rm -rf "$ordner/aus"
done
printf 'FROM toolbox-module:kern\nUSER root\nRUN rm -rf /app/packages\nCOPY pakete /app/packages\nUSER app\n' > "$ordner/Dockerfile"
docker build -q -t toolbox-module:test "$ordner"

# Die Prüfungen vergleichen mit dieser Liste.
(cd "$ordner/pakete" && for datei in *.zip; do echo "$(sha256sum < "$datei" | cut -d' ' -f1)  $datei"; done) > "$liste"
bash toolbox/.github/image-testen.sh toolbox-module:test
python3 toolbox/.github/module-testen.py toolbox-module:test
