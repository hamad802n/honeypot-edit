# Decoyline

Decoyline catches password-stealing malware on Windows. It plants fake
passwords, browser profiles, crypto wallets and app logins where stealers look
for the real ones. When a program opens one, Decoyline freezes it, cuts its
internet access and tells you what it touched.

Decoyline doesn't replace your antivirus. Keep Windows Defender on.

**This is a clean copy with modifications.** It starts from the public source
code of [A Better Antivirus](https://github.com/vulnix0x4/a-better-antivirus)
v0.12.3 by Vulnix, with parts removed, two risky behaviours fixed and a
browser-extension watch added. The first commit is the original code, untouched,
so every change can be seen in the commit history. Decoyline isn't made or
endorsed by the original developer.

> **Status: experimental.** Decoyline has passed its own automated tests but
> hasn't been installed on a real PC yet. Try it on a spare PC or in a virtual
> machine first.

## What's different from the original

### Fixed

| Problem in the original | What Decoyline does |
| --- | --- |
| Setup deleted everything in `C:\Program Files\Honeypot`, plus the scheduled tasks under `\Honeypot`, checking only the name. Another program using that name would have been wiped. | The deletion is gone. Setup leaves that folder and those tasks alone. |
| Setup copied any `aba-app.exe` found next to `aba.exe` into Program Files, unchecked in a build from source. The service then ran it with administrator rights and trusted it as its own. | Decoyline has no desktop app. It never installs, starts or trusts that file, and tests check this. |

### Added

- **Browser-extension watch:** alerts you about new or riskier extensions. See
  [Browser extensions](#browser-extensions).
- **`aba extensions`:** a command that lists the extensions that need a look.
- **Tests** for the extension watch and the desktop app fix.

### Removed or changed

- **Self-updates are off.** The updater can't reach the network, so an upstream
  build can never replace this one.
- **Windows only.** The macOS and Linux files are still here, but they aren't
  built or tested.
- The upstream download scripts, the separate `aba-cli` client, the demo media
  and the closed-source app's license file are gone.
- The original's name, website, Discord, email and donation links are removed
  from the program. Credit to the original stays here and in
  [NOTICE.md](NOTICE.md), which has the full list of changes.

## How it works

1. **Plant the bait.** Decoy files sit where real apps keep their secrets.
2. **A stealer opens one.** Normal apps leave decoys alone, but a stealer
   collecting every saved login reaches for the fake ones too.
3. **Decoyline freezes it.** The alert names the program and the bait. Kill it,
   let it run once, trust it, or block and quarantine it.

## Browser extensions

Malicious extensions steal through the browser itself, so they never touch
the decoys. Decoyline watches how extensions arrive instead. Every 2 minutes
it lists the extensions in your browsers and alerts you about new ones:

- **Critical:** forced on by a policy setting (so you can't remove it from
  the browser), loaded from a folder or through `--load-extension`, or added
  by another program with access to every website.
- **Warning:** added by another program, not signed by Mozilla, or installed
  from a store with access to every website plus cookies, web traffic, the
  clipboard or programs on your PC.
- **Note:** an ordinary new extension.

Each alert says how the extension got there, what it can do and how to remove
it. Decoyline never removes an extension itself. `aba extensions` lists the
ones that need a look (`--all` lists every one).

It can't tell what an extension does once it's running: a store extension
with ordinary permissions that turns malicious in an update only shows up if
the update asks for more.

## Build

You need Go 1.27.4 or newer.

```powershell
go build -o dist\aba.exe ./cmd/aba
```

The installer looks for the bait list next to the program, so copy it there:

```powershell
Copy-Item internal\baits\bait-places.txt dist\bait-places.txt
```

## Install

From an administrator PowerShell in the `dist` folder:

```powershell
.\aba.exe install
```

The command is still called `aba`. Try a harmless catch with `aba test`, check
protection with `aba doctor`, and remove everything with `aba uninstall`.

There are no automatic updates. To update, build the new version and run
`aba install --yes --keep-settings` from it.

## Development

```powershell
go vet ./...
go test ./...
```

Tests that touch the real system (audit rules, the Security log, firewall
filters) skip themselves unless `ABA_INTEGRATION=1` is set in an elevated shell.
They plant baits and can cut the network, so run them in a virtual machine.

In the last full run on Windows 11, 25 tests failed. The same 25 also fail in
the original code on that PC. All the tests added in Decoyline pass.

## License

[GPL-3.0](LICENSE), the same as the original, which requires modified copies to
keep it. Copyright (C) 2026 Vulnix for the original code. Changes are listed in
[NOTICE.md](NOTICE.md).
