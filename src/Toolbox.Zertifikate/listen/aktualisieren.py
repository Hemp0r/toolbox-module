#!/usr/bin/env python3
"""Holt neue CA-Listen und schreibt wurzeln.pem, zwischen.pem und stand.json neben dieses Skript.

Aufruf: python3 src/Toolbox.Zertifikate/listen/aktualisieren.py. Braucht openssl und Internet.
Danach die Änderungen ansehen und in module.json die "version" erhöhen, sonst bekommt sie niemand.
"""
import csv
import hashlib
import io
import json
import re
import subprocess
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).parent
ROOTS = "https://curl.se/ca/cacert.pem"
INTERMEDIATES = "https://ccadb.my.salesforce-sites.com/mozilla/MozillaIntermediateCertsCSVReport"
# Die aktuellen Aussteller von Let's Encrypt fehlen bei Mozilla.
LETS_ENCRYPT = [
    f"https://letsencrypt.org/certs/gen-y/{name}.pem"
    for name in ("int-ye1", "int-ye2", "int-ye3", "int-yr1", "int-yr2", "int-yr3", "root-ye-by-x2", "root-yr-by-x1")
]
PEM = re.compile(r"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----")
# So viel darf eine Liste kleiner werden. Mehr spricht für eine kaputte Quelle.
MAX_LOSS = 0.1


def fetch(url):
    with urllib.request.urlopen(url, timeout=90) as answer:
        return answer.read().decode("utf-8")


def describe(pem):
    """Fingerabdruck, Ablauf, Name und das PEM in einheitlicher Form. Kaputtes bricht das Skript ab."""
    done = subprocess.run(
        ["openssl", "x509", "-noout", "-fingerprint", "-sha256", "-enddate", "-subject", "-nameopt", "RFC2253,utf8,-esc_msb"],
        input=pem, capture_output=True, text=True, check=True)
    fields = dict(line.split("=", 1) for line in done.stdout.splitlines())
    fingerprint = next(value for key, value in fields.items() if key.lower().startswith("sha256")).replace(":", "").lower()
    body = "".join(pem.split("-----")[2].split())
    lines = "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
    end = datetime.strptime(fields["notAfter"], "%b %d %H:%M:%S %Y GMT").replace(tzinfo=timezone.utc)
    return fingerprint, end, fields["subject"], f"-----BEGIN CERTIFICATE-----\n{lines}\n-----END CERTIFICATE-----\n"


def collect(pool, pems):
    now = datetime.now(timezone.utc)
    return {fingerprint: (name, pem) for fingerprint, end, name, pem in pool.map(describe, pems) if end > now}


def main():
    with ThreadPoolExecutor(8) as pool:
        roots, report, *own = pool.map(fetch, [ROOTS, INTERMEDIATES, *LETS_ENCRYPT])
        csv.field_size_limit(10**8)
        rows = [PEM.search(row["PEM"]) for row in csv.DictReader(io.StringIO(report))]
        if None in rows or not all(PEM.search(text) for text in own):
            sys.exit("Eine Quelle enthält etwas anderes als Zertifikate. Nichts geändert.")
        new = {
            "wurzeln.pem": collect(pool, PEM.findall(roots)),
            "zwischen.pem": collect(pool, [row.group() for row in rows] + [PEM.search(text).group() for text in own]),
        }
        files = {}
        for name, found in new.items():
            path = HERE / name
            old = collect(pool, PEM.findall(path.read_text())) if path.exists() else {}
            if not found or len(found) < len(old) * (1 - MAX_LOSS):
                sys.exit(f"{name}: nur noch {len(found)} statt {len(old)} Zertifikate. Nichts geändert.")
            for sign, more, less in (("+", found, old), ("-", old, found)):
                for fingerprint in sorted(more.keys() - less.keys()) if old else []:
                    print(f"{sign} {name}: {more[fingerprint][0]}")
            print(f"{name}: {len(found)} Zertifikate, vorher {len(old)}")
            files[name] = "".join(found[fingerprint][1] for fingerprint in sorted(found)).encode()

    # Erst jetzt schreiben: Scheitert vorher etwas, bleibt alles, wie es war.
    for name, content in files.items():
        (HERE / name).write_bytes(content)
    state = {"date": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
             "sha256": {name: hashlib.sha256(content).hexdigest() for name, content in files.items()}}
    (HERE / "stand.json").write_text(json.dumps(state, indent=2) + "\n")


if __name__ == "__main__":
    main()
