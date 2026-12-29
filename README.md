# Toolbox modules

The modules that come with [Toolbox](https://github.com/Hemp0r/toolbox), a set of small tools for your own server.

| Module | What it does | Code |
|---|---|---|
| **Snippets** | Keeps short texts and hands them from one device to the next | `src/Toolbox.Snippets` |
| **Files** | Stores files for a few days | `src/Toolbox.Dateien` |
| **Pictures** | Converts, resizes and redacts pictures, shows and removes metadata | `src/Toolbox.Bilder` |
| **Documents** | Merges, splits and cleans PDFs, removes metadata from documents | `src/Toolbox.Dokumente` |
| **Generators** | Passwords and QR codes | `src/Toolbox.Generatoren` |
| **Certificates** | Shows the certificate and TLS versions of an address | `src/Toolbox.Zertifikate` |

You do not install anything from here by hand. A new Toolbox already has these modules, except Certificates, which an
administrator installs on the "Modules" page. Updates show up there too. Each version is a [release](https://github.com/Hemp0r/toolbox-module/releases), and the list Toolbox reads is on the
branch `katalog`.

## Development

Toolbox itself is a Git submodule in `toolbox`. The SDK, the build settings and the test helpers come from there, and the tests run
each module inside the real server.

```bash
git clone --recurse-submodules https://github.com/Hemp0r/toolbox-module.git
cd toolbox-module
dotnet build
dotnet test   # needs qpdf, on macOS: brew install qpdf
```

- **Write a module:** see the [guide](docs/modul-schreiben.md) (German). What Toolbox expects from a module is the
  [module contract](https://github.com/Hemp0r/toolbox/blob/main/docs/modul-vertrag.md).
- **Publish a version:** raise `version` in `module.json`. After the merge, CI publishes it. A published version never changes.
- **Renew the CA lists** of Certificates before each release of it, and at least every three months:
  `python3 src/Toolbox.Zertifikate/listen/aktualisieren.py`, then raise its `version`.
- **Ship it with new installations:** Toolbox lists the versions in its image in `src/Packages/module.sha256`.
- **Use something new from Toolbox:** move the submodule: `git -C toolbox fetch && git -C toolbox checkout origin/main`.

## Security

Please report security problems privately, as described in the
[security policy of Toolbox](https://github.com/Hemp0r/toolbox/security/policy).

## License

[MIT](LICENSE). Image conversion uses [Magick.NET](https://github.com/dlemstra/Magick.NET), which comes with its own licenses.
Certificates uses [BouncyCastle](https://www.bouncycastle.org) and CA lists from Mozilla, the CCADB and Let's Encrypt, see
[their licenses](src/Toolbox.Zertifikate/Lizenzen.txt).
