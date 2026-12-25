# Notice

Decoyline is a modified version of **A Better Antivirus** (ABA) by Vulnix,
<https://github.com/vulnix0x4/a-better-antivirus>, taken from its `main` branch
on 2026-12-19 (release v0.12.3). The original is licensed under the GNU General
Public License v3.0, and so is Decoyline: see [LICENSE](LICENSE).

Decoyline is not made, endorsed or supported by the original developer. Don't
send them bug reports about it.

## Changes from the original (2026-12-19)

- **Name.** The product is called Decoyline. The Go module path is `decoyline`
  instead of `github.com/vulnix0x4/a-better-antivirus`. The original's website,
  Discord, email addresses and donation links are removed from the program.
- **No self-updates.** The updater can't reach the network (`internal/update`:
  `Disabled`), the original's release keys are removed, and automatic updates
  are off by default. A Decoyline build can never be replaced by an upstream
  build.
- **Windows only.** Only the Windows build is supported. The macOS and Linux
  source files are still in the tree but aren't built or tested.
- **Removed:** the upstream installer scripts (`install.ps1`, `install.sh`),
  which downloaded upstream builds from the original's server; the separate
  `aba-cli` client; the demo media and screenshots; and `LICENSE-APP.md`, which
  covered the original's closed-source desktop app. That app isn't part of
  Decoyline.
- **No desktop app, ever** (`paths.DesktopApp = false`). Upstream setup
  copied any `aba-app.exe` found next to `aba.exe` into Program Files,
  unchecked in a build from source. The service then started it with the
  person's administrator rights on every alert and counted it as Decoyline
  itself. Now setup never installs one, and the service and notifications
  never start or trust one, even if a file of that name appears in the
  install folder.
- **No Honeypot clean-up.** Upstream setup deleted the scheduled tasks under
  `\Honeypot` and all of `C:\Program Files\Honeypot` (the original project's
  first name), checking nothing but the name. Decoyline never used that name,
  so the deletion is gone (`migrateLegacy`).
- The original changelog is kept as [UPSTREAM-CHANGELOG.md](UPSTREAM-CHANGELOG.md).

## Added in Decoyline

- **Browser extension watch** (`internal/extwatch`, `internal/service/extensions.go`,
  `aba extensions`). Every 2 minutes the service lists the extensions in the
  protected people's browser profiles, plus the ones forced on by policy or
  added through the registry. The browser folders come from the protected
  bait-places list, so the program itself names none (the original's rule
  against looking like a stealer to antivirus engines).
  It raises an alert for an extension it hasn't seen before, or one that
  became riskier. Critical: forced on by policy, loaded from a folder or the
  command line, or added by another program with access to every site.
  Warning: added by another program, unsigned (Firefox), or from the store
  with access to every site plus cookies, web traffic, the clipboard or
  native programs. Otherwise a quiet note. It never changes or removes an
  extension, and never opens a profile that holds a bait.

The original's NetShield DNS filter, clipboard trap, miner trap, Clean up and
ransomware undo features aren't in its public source. Decoyline doesn't have
them either. Only their settings fields remain, and nothing reads them.
