# CertScope

CertScope is a standalone Windows 10/11 x64 app that checks SSL/TLS certificates and warns before they expire. It belongs with FolderScope, NetScope, and ADScope: a small tool you can drop on a machine and run without an installer.

Version 1.0.0. Double-click `CertScope.exe`. No install, no runtime to download.

## What it checks

Add a host, `host:port`, or URL. Port 443 is assumed. Paste a list, or import a `.txt` or `.csv` file. The same host and port is kept once.

| Port | How CertScope connects |
| --- | --- |
| 443, 636, 993, 995, 8443, and other TLS ports | Direct TLS |
| 25, 587 | SMTP `STARTTLS` |
| 143 | IMAP `STARTTLS` |
| 110 | POP3 `STLS` |
| 3389 | RDP negotiation, then TLS |

Check all runs the endpoints in parallel, with a progress bar and Cancel. Each row shows host, port, status, days left, expiry date, subject CN, issuer, chain validity, hostname match, and the error reason. Further right are SANs, key type and size, signature algorithm, TLS version, and when it was last checked. A cell that does not fit shows the full text in a tooltip.

Status colors:

- **OK** — chain and hostname are acceptable, and expiry is outside the warning window.
- **Expiring** — inside the warning window (default 30 days) and outside the critical window. Amber.
- **Critical** — inside the critical window (default 7 days). Red on orange, separate from Expiring.
- **Expired** — the leaf, or a certificate in the chain, is already past its end date.
- **Error** — the endpoint could not be checked (timeout, refused connection, STARTTLS refused, and similar). The Error column carries the reason.

Under the grid, the details pane splits the chain from the certificate. The chain lists each certificate by role and common name (Leaf, Intermediate, Root). The property grid shows subject, issuer, valid from, valid to, days left, SANs, key, signature, SHA-1, SHA-256, and TLS version. Problems are written in plain language: self-signed, untrusted root, name mismatch, expired intermediate, and the other chain failures Windows reports. Export the selected certificate as `.cer` (DER) or `.pem`, or copy the details.

**Certificate stores** lists LocalMachine and CurrentUser certificates from My, WebHosting, Remote Desktop, Root, and CA, with expiry and days left. Filter to expiring or expired. LocalMachine may be empty when the account cannot read that store.

**Settings** changes the warning window, the critical window, the per-endpoint timeout, and how many checks run at once. The desktop app saves those values for the next launch.

Save and load the endpoint list as text or CSV. Export the grid to CSV or an HTML report.

## Command line

Use this with Task Scheduler when you want a job that fails if a certificate is getting old.

```text
CertScope.exe --check C:\Tools\endpoints.txt --csv C:\Tools\reports\certs.csv --warn 30 --critical 7
```

| Exit code | Meaning |
| --- | --- |
| 0 | Every endpoint is OK. |
| 1 | At least one certificate is expiring or expired. |
| 2 | The arguments or an input/output file are invalid. |
| 3 | At least one endpoint could not be checked, and none are expiring or expired. |

`CertScope.exe --help` prints the full option list. `--html` writes the same report the desktop app exports. The command line does not read the settings file; pass `--warn` and `--critical` on the command.

Example list:

```text
# one host, host:port, or URL per line
portal.example.com
mail.example.com:587
ldaps://dc1.example.com
rdp.example.com:3389
```

A CSV may use `host,port` or `host,port,mode`. Modes are `tls`, `smtp`, `imap`, `pop3`, and `rdp`.

### Task Scheduler

1. Create a task that runs whether or not you are logged on, if the account is allowed to reach the endpoints.
2. Program: `C:\Tools\CertScope.exe`
3. Arguments: `--check C:\Tools\endpoints.txt --csv C:\Tools\reports\certs.csv --warn 30 --critical 7`
4. Start in: `C:\Tools`
5. On the Settings tab, leave “stop the task if it runs longer than” long enough for the list.
6. Alert when the last result is not `0`.

## Build

The core library is `CertScope.Core`. Tests live in `tests/CertScope.Tests` and generate certificates in memory.

```bash
dotnet test -c Release
dotnet publish src/CertScope.App/CertScope.App.csproj -c Release -r win-x64 --self-contained \
  -p:PublishSingleFile=true \
  -p:IncludeNativeLibrariesForSelfExtract=true \
  -p:EnableCompressionInSingleFile=true \
  -p:EnableWindowsTargeting=true
```

The publish command produces `CertScope.exe`.

## Limitations

- Revocation (CRL and OCSP) is not checked. A chain can look valid while a certificate is revoked.
- Trust uses the Windows certificate store on the computer running the check. A missing root is reported as untrusted.
- STARTTLS and RDP cover the common handshake. Servers that demand a client certificate, or that speak a nonstandard banner, come back as errors.
- The certificate store tab reads the stores Windows exposes to this process. It does not inventory other machines.
- CertScope does not renew certificates or send mail. The exit code is the hook for a scheduler or monitoring job.
- `--demo` opens the window with fictional Harborline results and does not use the network. It is there for screenshots, not for a real inventory. If the machine cannot mint a certificate (the Windows crypto provider returns an error), CertScope uses a packaged copy of that same sample.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to report bugs, suggest features, and submit pull requests. Please follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## License

MIT, see [LICENSE](LICENSE).

