# Release readiness

**Verdict: not ready to publish.** The code and documentation are prepared for
review. The blockers below are owner decisions and validation that could not be
done in the preparation environment.

## Publication blockers

| # | Blocker | Owner | Notes |
|---|---|---|---|
| 1 | **Git author identity** | Owner | The existing local commit and the configured Git identity use a personal e-mail address. Pushing publishes it. See "Clean history" below. |
| 2 | **Installer not run on real hardware** | Maintainer | Unit, broker and namespace tests passed on Debian 13 in a disposable container ([testing](testing.md)). Still needed: run CI once, then the installer on a disposable Debian 13 VM with Wi-Fi ([plan](release-plan.md#next-steps-in-order)). Until then the installer stays labelled experimental. |

Decided on 2026-11-29: licence (PolyForm Noncommercial 1.0.0, holder
`just-some-tall-bloke`), security reporting (GitHub private vulnerability
reporting, to be enabled after the repository is created), and no outside code
contributions for now.

## Owner decisions (non-blocking but needed soon)

- Whether the third-party exit-country probe (`api.country.is`) should become
  optional or configurable ([security](security.md)).
- Whether the disabled starter profiles (`sluice/catalog.py`) should ship.
  They hold public entry domains only and are not currently used by the UI.
- The repository URL and maintainer name to show publicly. Nothing is invented here.

## Privacy and provenance audit (summary)

Scope: every file proposed for publication: text, SVG, PNG chunks, fixtures,
links and Git metadata.

- Household IP and MAC values, the private appliance address, provider server
  labels, private paths and personal identifiers: **none found** by the scanner
  run against a local denylist of known private values (`.work/`, untracked).
- Generic examples: RFC 1918 addresses (192.168.50.0/24, 192.168.0.0/24),
  RFC 5737/2544 test ranges, `02:00:00:…`/`00:11:22:33:44:55` MACs and `.invalid`
  domains. These are illustrative and deliberate.
- Credentials and keys: none. Test fixtures build synthetic WireGuard keys from
  repeated bytes and are allow-listed by path in `tools/scan_release.py`.
- Images: `icon.png` has no metadata chunks (IHDR/IDAT/IEND only). The SVGs are
  hand-written. The service logos (`vidio`, `rcti-plus`) and the raster favicons
  with the old mark were removed.
- Third-party material: see [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).
- Removed as private and operational:
  - a provider-specific provisioning helper (private path, provider server labels);
  - UI presets that linked household-served logos;
  - legacy acceptance of a private backup variant.

## Clean-history procedure (recommended)

The existing local repository has one commit (`.gitattributes`). Its author
metadata contains a personal e-mail address. History has **not** been rewritten.
To publish without it, the owner should either:

1. The owner chose a public name (`just-some-tall-bloke`) and will set the
   GitHub noreply address (shown at github.com/settings/emails) for this
   repository only:
   `git config user.name "<public name>"` and
   `git config user.email "<public address>"`.
2. Create a fresh repository for publication, after reviewing the files:

   ```sh
   git clone --no-local <this-checkout> <review-copy>   # review copy (optional)
   mkdir <publish-dir> && cd <publish-dir>
   git init -b main
   # copy reviewed tracked files only (no .git, .work, .venv)
   git add -A && git commit -m "Initial public release"
   ```

   or, inside this repository, create an orphan branch with the public identity
   and publish only that branch. Either way, check `git log --format='%an <%ae>'`
   before any push.
