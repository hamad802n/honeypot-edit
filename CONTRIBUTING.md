# Contributing

Decoyline is licensed under the GPL-3.0. Contributions are accepted under the
same license.

## Developing

You need Go (see `go.mod`). Before sending a change:

```powershell
go vet ./...
go test ./...
go build -o dist\aba.exe ./cmd/aba
```

Tests that touch the real system (audit rules, the Security log, firewall
filters) skip themselves unless `ABA_INTEGRATION=1` is set in an elevated shell.
They plant baits and can cut the network, so run them in a virtual machine,
not on your own PC.

## Layout

- **Shared code** is every file without a system in its name: the engine,
  severity logic, alerts, configuration, the CLI and the service's main loop.
- **Windows code** is in files named `*_windows.go`, plus the Windows-only
  packages `winsec`, `evtlog`, `etw` and `instant`.
- The `*_linux.go` and `*_darwin.go` files come from the original project.
  Decoyline doesn't build or test them.
