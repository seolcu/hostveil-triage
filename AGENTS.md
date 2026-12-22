# AGENTS.md

`hostveil-triage` collects a read-only evidence bundle from a Linux host and reports whether it shows a compromise. It is an add-on for Hostveil, which finds it at a fixed path and runs it for `hostveil triage`.

- Run `scripts/gate.sh` before every push.
- Never collect from your own machine while testing. Use a container or `lab/lab.sh`.
- Collection never changes the host. The bundle directory is the only thing it writes.
- Analysis reads the bundle and nothing else, so anyone can repeat it offline. Old bundles must keep working: do not rename manifest or artifact fields.
- Evidence that could not be collected becomes an artifact error or a gap in the report. It must never read as "nothing found".
- Reach the OS through `internal/platform`. Commands are argv lists, never a shell.
- Standard library only.
- Hostveil depends on the archive and checksum file names in `.goreleaser.yaml`, on `hostveil-triage version` printing the version last, and on the install path. This repository depends on `hostveil scan --only forensic --json`.
- Results in `lab/measurements/` are records. Do not edit them.
- Comments describe the current code in two or three lines. History belongs in commit messages.
- The writing rules in Hostveil's AGENTS.md apply here.

Releases are cut by hand: `gh release create vX.Y.Z --target "$(git rev-parse origin/main)" --title vX.Y.Z --notes-file notes.md`. The tag starts the build. Never move or delete a published tag.
