# hostveil-triage

[한국어](README.ko.md)

An add-on for [Hostveil](https://github.com/seolcu/hostveil) that helps you find out whether a Linux server has already been broken into. It collects evidence from the running host into one directory and reports what that evidence shows. It changes nothing on the host apart from writing that directory.

## Installation

With Hostveil 4.0 or newer:

```bash
hostveil addon install triage
sudo hostveil triage
```

To analyse bundles on another machine, download the archive for that machine from the [releases page](https://github.com/seolcu/hostveil-triage/releases) and run `hostveil-triage` directly. It takes the same arguments as `hostveil triage`. Collection needs Linux; the other commands also run on macOS.

## Collecting a bundle

```bash
sudo hostveil triage --out /mnt/usb/evidence --since 30d
```

| Flag | Default | Description |
|---|---|---|
| `--out DIR` | `./hostveil-triage-<host>-<time>` | Where to write the bundle. It must not exist or must be empty. Use another disk if you may need to show the evidence to someone. |
| `--since SPAN` | `30d` | How far back to read logs and file changes: `7d`, `2w`, `48h`. |
| `--sign-key FILE` | none | Sign `manifest.json` with this Ed25519 private key. |
| `--tsa URL` | none | Get an RFC 3161 timestamp for `manifest.json` from this authority. |
| `--json` | off | Print structured JSON. |

Processes and sockets are read first, then the files that let a program survive a reboot, then the logs. This is the order in which the evidence would disappear. Password hashes are never copied: for `/etc/shadow` the bundle records only whether each account has a password, has none, or is locked.

## Verdicts

| Verdict | Meaning |
|---|---|
| Attempt | An attack that left no sign of success, such as the scans and password guesses every public server receives. |
| Suspicious | Something a normal host also does, for you to confirm. |
| Compromise | Something a healthy host does not do, such as a script run from an upload directory or a setuid program that no package installed. A dpkg diversion does not count as an owner. |

A setuid program that a diversion names as the moved original of a packaged file counts as packaged if its contents match the package's checksum. dpkg does not record whether that file was setuid, so a setuid copy of a packaged shell registered this way is not reported. One that could not be compared, because it or its package's checksums are unreadable or it is very large, for example, is listed as a gap. If the package has no checksum for it, it is reported as a compromise.

Each item in `report.md` names the artifact and line it is based on. The report also lists the questions the bundle cannot answer because the host did not keep the evidence. Most of those come from Hostveil's forensic-readiness check (`hostveil scan --with forensic`), which triage runs if Hostveil is installed. A command that was not available or stopped part way and a log that could not be read are listed there too, including rotated logs compressed with xz, bzip2 or zstd, which triage copies but does not decompress. So is a package check that says it skipped something, even when it exits with 0: dpkg without the file list of a package, or rpm unable to read its database. The lines saying so are kept in the bundle. So is the number of web requests whose log line does not show clearly which client sent them, and for each log the number of lines that record a web request in a form triage cannot read. A line where a quoted request follows the status, and the field before the status has no protocol, is judged by that field and counted too: in a log that puts the User-Agent there, the request after the status is the real one and is not judged. The exit code is 3 when there is a sign of compromise.

## Working with a bundle

| Command | What it does |
|---|---|
| `hostveil triage verify DIR` | Hashes the files again and names any that changed, are missing or were added. `--pub-key` checks the signature and `--tsa-ca` the timestamp. |
| `hostveil triage analyze DIR` | Writes the report again from the bundle alone. Log times without a zone are read in the time zone of the collected host. |
| `hostveil triage diff BASE CURRENT` | Compares two bundles: new accounts, SSH keys, persistence files, setuid programs, listening ports, kernel modules, containers and modified packages. Evidence that either bundle lacks is listed separately. |
| `hostveil triage keygen` | Creates an Ed25519 key pair. |
| `hostveil triage seal DIR` | Signs or timestamps a bundle that was copied to another machine, so the private key never has to be on the host under examination. |
| `hostveil triage export DIR` | Writes a CASE/UCO JSON-LD document. |

`diff` exits with 0 when it compared everything and found no sign of compromise, 3 when a change is one, and 4 when none is but some evidence could not be compared. With `--json`, `gaps` names that evidence, the bundle that lacks it and the reason. When the baseline has no listing to compare with, only what is a sign of compromise by itself is reported as a change, such as a setuid program no package owns. The rest is under `uncompared` in the gap. When the baseline has only part of the setuid listing, a program it may have missed goes there too, provided a package owns it and the current bundle shows that it has not changed since the baseline was collected. If the package check is missing or did not finish, or rpm could not read its database, the program is reported as a compromise. So is a program under a dpkg diversion when the file list of any package is missing, because an owner for it does not show that it was checked. Two bundles collected without root usually give 4, because many files could not be read.

Collection ends by printing the SHA-256 of `manifest.json`. Write it down somewhere the host cannot reach. An intruder with root could change both the evidence and the manifest, and that hash is how you would notice.

## Limits

Triage runs on the host it examines and uses that host's kernel and tools. It compares several views of the same data to find hidden processes, but a kernel rootkit can lie to all of them. A report with no signs of compromise describes the evidence this host recorded and does not prove that the host is clean.

## Measurements

`lab/` holds the experiments that compare triage with rkhunter, chkrootkit, Lynis and UAC, and their results. See [lab/README.md](lab/README.md).

## Development

Go 1.26, standard library only. `scripts/gate.sh` runs every CI check. Report security problems privately through the repository's Security tab.

This code was part of Hostveil until v3.41.1 and was split out with its history. References such as `seolcu/hostveil#938` in old commits point to pull requests there.

## License

[GPL-3.0](LICENSE)
