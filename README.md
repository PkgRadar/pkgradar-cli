# pkgradar-cli

PkgRadar's CI gate and static package scanner as a single binary, plus the
GitHub Actions composite that wraps it.

```sh
pkgradar gate --lockfile package-lock.json --fail-on high
```

This repo is the entire installable surface area for the gate. Fork, vendor,
audit, or run it as-is — there's no closed-source path to the binary you run.

## Install

### Prebuilt binaries

The one-liner picks the right asset, verifies it runs, and installs it
(`PKGRADAR_VERSION=vX.Y.Z` pins a release; `PKGRADAR_BIN_DIR` overrides
`/usr/local/bin`):

```sh
curl -sSfL https://pkgradar.com/install.sh | sh
```

Each release tag (`v0.11.7`+) attaches:

- `pkgradar-x86_64-unknown-linux-musl.tar.gz` — **static** (no glibc; runs on any Linux incl. Alpine)
- `pkgradar-aarch64-unknown-linux-musl.tar.gz` — static
- `pkgradar-x86_64-unknown-linux-gnu.tar.gz` — dynamic glibc (builder's glibc; needs a recent distro)
- `pkgradar-aarch64-unknown-linux-gnu.tar.gz`
- `pkgradar-x86_64-apple-darwin.tar.gz`
- `pkgradar-aarch64-apple-darwin.tar.gz`
- one `pkgradar-<target>.sha256` per archive (`<sha256>  <archive>`)

Manual install (no `api.github.com` call — that endpoint is rate-limited per IP
and 403s on shared CI egress; `releases/latest/download/` is a plain redirect):

```sh
ARCH=$(uname -m); OS=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$OS-$ARCH" in
  linux-x86_64)   ASSET="pkgradar-x86_64-unknown-linux-musl.tar.gz" ;;
  linux-aarch64)  ASSET="pkgradar-aarch64-unknown-linux-musl.tar.gz" ;;
  darwin-x86_64)  ASSET="pkgradar-x86_64-apple-darwin.tar.gz" ;;
  darwin-arm64)   ASSET="pkgradar-aarch64-apple-darwin.tar.gz" ;;
  *) echo "unsupported platform: $OS-$ARCH (use 'cargo install pkgradar')" >&2; exit 1 ;;
esac
BASE="https://github.com/PkgRadar/pkgradar-cli/releases/latest/download"   # or .../releases/download/vX.Y.Z
curl -sSfL "$BASE/$ASSET" -o "$ASSET"
curl -sSfL "$BASE/${ASSET%.tar.gz}.sha256" | sha256sum -c -     # macOS: shasum -a 256 -c -
tar -xzf "$ASSET"
sudo install -m 0755 pkgradar /usr/local/bin/
```

### From crates.io

```sh
cargo install pkgradar --locked
```

### From source

```sh
git clone https://github.com/PkgRadar/pkgradar-cli
cd pkgradar-cli
cargo install --path . --locked
```

## GitHub Actions

The composite action lives at the root of this repo, so you can use it
directly without specifying a subpath:

```yaml
- uses: PkgRadar/pkgradar-cli@v1
  with:
    token: ${{ secrets.PKGRADAR_TOKEN }}
    fail-on: high
    # lockfile: pnpm-lock.yaml   # optional override; auto-detects otherwise
```

| Input       | Required | Default | Meaning                                                                                                       |
|-------------|----------|---------|---------------------------------------------------------------------------------------------------------------|
| `token`     | yes      | —       | API token from <https://pkgradar.com/dashboard/keys>                                                          |
| `lockfile`  | no       | auto    | Explicit lockfile path(s), space/newline-separated. Unset = recursively discover and gate every supported lockfile in the repo (errors if none found). |
| `fail-on`   | no       | `high`  | Block on this risk level or worse (`low`, `review`, `high`)                                                   |
| `fail-on-cve` | no     | —       | Also block on known-vulnerability advisories (plain CVEs) at or above this severity (`low`, `moderate`, `high`, `critical`). Off by default. |
| `config`    | no       | —       | Path to a `.pkgradar.yml` config file                                                                         |
| `fail-open` | no       | `true`  | Exit 0 on transport-level API errors (timeout, 5xx). Set `false` to harden.                                   |
| `baseline`  | no       | auto    | Git ref to diff against — gate only deps added/bumped vs it. Unset = the PR merge-base on `pull_request` events, whole lockfile otherwise. Use `fetch-depth: 0`. |
| `version`   | no       | latest  | Pin a specific `pkgradar` CLI release tag, e.g. `v0.11.7`                                                     |
| `base-url`  | no       | —       | Override `https://pkgradar.com` (self-hosted only)                                                            |

The install step downloads a prebuilt binary straight from
`github.com/PkgRadar/pkgradar-cli/releases/latest/download/<asset>` (no
`api.github.com` call, so no per-IP rate limit on shared runners), preferring
the static musl build on Linux with the glibc build as fallback, verifies the
published `.sha256`, and checks the binary actually executes on the runner.
Cold start is a few seconds. Only if no prebuilt runs on the platform does it
fall back to `cargo install` — loudly, with a `::warning::` in the run summary,
since that takes minutes.

## GitLab CI

A ready-made template is hosted on pkgradar.com:

```yaml
include:
  - remote: 'https://pkgradar.com/templates/pkgradar.gitlab-ci.yml'

pkgradar-gate:
  extends: .pkgradar-base
  stage: test
  variables:
    PKGRADAR_FAIL_ON: high
```

`PKGRADAR_TOKEN` must be set in Settings → CI/CD → Variables.

> **Heads-up — "Protect variable" is ON by default.** A protected GitLab variable
> is only exposed on protected branches/tags, so a merge-request pipeline from an
> ordinary feature branch sees an *empty* token and the gate fails with
> "PKGRADAR_TOKEN is not set". When adding the variable, **un-check "Protect
> variable"** (or protect the branches you run MRs from). This is the most common
> first-run snag.

## Configure

```sh
export PKGRADAR_TOKEN="rps_..."
export PKGRADAR_BASE_URL="https://pkgradar.com"   # optional
```

Or commit a `.pkgradar.yml` at the root of your repo:

```yaml
fail_on: high
# Optional: also fail on known CVE advisories at or above this severity.
# Off by default (advisories are shown as warnings, not blocking).
# One of: low | moderate | high | critical.
fail_on_cve: high
timeout_ms: 30000
fail_open: true
allowlist:
  - "@types/node@22.5.4"   # reviewed and approved internally
watchlist:
  - "react@18.3.1"
```

CLI flags override the config file on conflict.

### Waivers — downgrade a reviewed false positive

`allowlist` bypasses a spec entirely (it's never scanned). A **waiver** is the
auditable alternative: the package is still scanned and reported, but a matched
finding is moved out of the FAIL set instead of blocking the build. Waivers match
by name glob + optional semver range and carry a reason, optional reviewer, and
optional expiry.

```yaml
waivers:
  - package: "sharp"                 # name glob (* wildcard) — required
    versions: ">=0.33.0, <0.34.0"    # semver range — optional (omit = all versions)
    reason: "reviewed FP — native libvips binding"  # required
    reviewer: "ops@example.com"      # optional
    expires: "2026-09-01"            # optional YYYY-MM-DD
```

A waived package prints as `WAIVE` (not `BLOCK`) and does not fail the build. An
**expired** waiver stops applying — the finding blocks again with a warning — so
waivers can't silently become permanent. A waiver with no `expires` works but
warns. A version outside the range (or a future out-of-range version) is **not**
waived.

## Commands

### `pkgradar gate`

Asks the gate endpoint whether each spec should be blocked. Exits non-zero
when any spec breaches `--fail-on`. Combine with `--lockfile` to batch every
transitive in one call.

```sh
pkgradar gate lodash@4.17.21 left-pad@1.3.0 --fail-on high
pkgradar gate --lockfile pnpm-lock.yaml --fail-on review
pkgradar gate rails@8.0.0 --ecosystem rubygems
```

`--ecosystem` accepts exactly: `npm`, `pypi`, `rubygems`, `cargo`, `maven`,
`nuget`, `composer`. Positional specs without it are classified by separator
(`==` → PyPI, otherwise npm), so RubyGems/Cargo/Maven/NuGet/Composer specs
need the flag; lockfiles carry their ecosystem and never do.

#### Coverage policy: what happens when a dependency can't be scanned

New dependencies that can't be scanned (monthly scan quota exhausted, or a
scanner error) come back as `risk=unscanned` / `risk=error`. What the gate does
with them is your **workspace coverage policy** (Dashboard → Settings → "Allow
checks with incomplete coverage"):

- **allowed (fail-open, default):** the gate stays green but prints a loud
  `::warning::` — "scanned NOTHING new for N package(s) … coverage is PARTIAL".
- **strict:** the server blocks those specs; the CLI exits 1 with a
  `::error::` naming the count and the fix (enable the setting, raise your
  quota, or upgrade). The verdict line says "blocked because they could NOT be
  scanned", not "blocked at or above `high`", so a quota problem is never
  mistaken for a malware finding.

`--format json` carries the same signal: `quota_exhausted`, `unscanned`,
`notice`, and `skipped_via_allowlist` (specs the server skipped via your
dashboard allowlist).

By default `--fail-on` gates on PkgRadar's supply-chain risk verdict only;
known-vulnerability advisories (plain CVEs) are shown as informational
warnings and don't block. Add `--fail-on-cve <severity>` (or set
`fail_on_cve:` in `.pkgradar.yml`) to ALSO fail the build on advisories at
or above that severity (`low`, `moderate`, `high`, `critical`) — npm-audit-
style CVE gating in the same step:

```sh
pkgradar gate --lockfile package-lock.json --fail-on high --fail-on-cve high
```

#### Merge-request (diff) mode

By default `pkgradar gate` evaluates the **whole** lockfile, so a pre-existing
high-risk dependency fails every pipeline. On merge requests, pass `--baseline
<git-ref>` to gate only the dependencies the change **adds or version-bumps**:

```sh
pkgradar gate --baseline "$CI_MERGE_REQUEST_DIFF_BASE_SHA"    # GitLab
pkgradar gate --baseline "$(git merge-base origin/main HEAD)" # generic
```

It diffs the current lockfile(s) against the ref (`git show <ref>:<lockfile>`)
and gates only the new `name@version` specs. A pre-existing flagged dep no longer
blocks an unrelated MR; the same dep newly added still does. Requires git on PATH
and the ref fetched (CI shallow-clones — use `fetch-depth: 0` or a `git fetch` of
the target). If the ref can't be resolved, the gate falls back to the full
lockfile with a warning (never less safe). The GitHub Action and GitLab template
wire this automatically on PR/MR pipelines — no flag needed.

### `pkgradar scan`

Returns the full scan report rather than the gate decision. Use this when
you want to see *why* a release would be blocked.

```sh
pkgradar scan @scope/name@1.2.3 --format json | jq '.[0].findings'
pkgradar scan --lockfile yarn.lock --format json
```

### `pkgradar version`

Prints the binary version and the resolved API endpoint.

## Lockfile support

### npm ecosystem

| Format                  | Supported               |
|-------------------------|-------------------------|
| `package-lock.json` v1  | Yes                     |
| `package-lock.json` v2  | Yes                     |
| `package-lock.json` v3  | Yes                     |
| `npm-shrinkwrap.json`   | Yes                     |
| `pnpm-lock.yaml` v6+    | Yes                     |
| `yarn.lock` v1          | Yes                     |
| `yarn.lock` v2+ (Berry) | No — errors with a hint |

### PyPI ecosystem

| Format                        | Supported                                            |
|-------------------------------|------------------------------------------------------|
| `requirements.txt`            | Yes — only fully-pinned (`==`) entries are gated     |
| `requirements.lock` (pip-tools) | Yes                                                |
| `constraints.txt`             | Yes                                                  |
| `Pipfile.lock`                | Yes (default + develop sections)                     |
| `poetry.lock`                 | Yes                                                  |
| `uv.lock`                     | Yes                                                  |
| `pdm.lock`                    | Yes                                                  |

### RubyGems ecosystem

| Format          | Supported                                                                       |
|-----------------|---------------------------------------------------------------------------------|
| `Gemfile.lock`  | Yes (GEM block, registry-resolved pins; GIT/PATH/PLUGIN sources skipped)        |
| `gems.locked`   | Yes                                                                             |

### Cargo (Rust / crates.io) ecosystem

| Format        | Supported                                                                |
|---------------|--------------------------------------------------------------------------|
| `Cargo.lock`  | Yes (registry+ and sparse+ sources; git+ and workspace crates skipped)  |

### Maven (Java / Maven Central) ecosystem

| Format     | Supported                                                                                  |
|------------|--------------------------------------------------------------------------------------------|
| `pom.xml`  | Yes — `<dependency>` blocks with concrete pinned versions; `${prop}` / `[1,2)` ranges skipped, `<dependencyManagement>` ignored |

Maven specs use the `groupId:artifactId@version` shape, e.g.
`com.fasterxml.jackson.core:jackson-databind@2.17.0`.

### NuGet (.NET / nuget.org) ecosystem

| Format                  | Supported                                                            |
|-------------------------|----------------------------------------------------------------------|
| `packages.lock.json`    | Yes (PackageReference lockfile; `type: Project` entries skipped)     |
| `packages.config`       | Yes (legacy XML format)                                              |
| `project.assets.json`   | Yes (resolved restore graph; `type: project` entries skipped)        |

NuGet specs use `Id@Version`, e.g. `Newtonsoft.Json@13.0.3`. IDs are
case-insensitive on the registry.

### Composer (PHP / Packagist) ecosystem

| Format          | Supported                                                                                |
|-----------------|------------------------------------------------------------------------------------------|
| `composer.lock` | Yes (`packages` + `packages-dev` arrays; `metapackage` and `dev-*` refs skipped)         |

Composer specs use `vendor/name@version`, e.g. `symfony/console@v6.4.1`.

The parser deduplicates by `(ecosystem, name, version)`, normalizes
PyPI names per PEP 503, and skips non-registry refs (`file:`, `link:`,
`workspace:`, `git+`, `github:`, direct URL specs).

## Fail-open behaviour

Network or transport-level errors (timeout, 5xx, DNS) print a warning and
exit 0 by default — security tooling shouldn't take down a deploy pipeline
because PkgRadar had a 30-second blip. Set `fail_open: false` in
`.pkgradar.yml` (or pass `--no-fail-open`) once your gate cadence is stable.

## Exit codes

| Code | Meaning                                                                                                   |
|------|-----------------------------------------------------------------------------------------------------------|
| `0`  | All specs passed the gate (including "nothing to gate": allowlisted-only, or a diff-mode MR with no new deps). |
| `1`  | At least one spec was blocked — on a finding at/above `--fail-on`, on `--fail-on-cve`, or as unscanned under a strict coverage policy. |
| `2`  | Argument error from the CLI parser: `PKGRADAR_TOKEN` env var **unset** (and no `--token`), unknown flag, or a bad value for `--fail-on` / `--ecosystem` / `--format`. |
| `3`  | Runtime error: token present but **empty/whitespace/invalid** (or rejected by the API — never fail-opened), bad `.pkgradar.yml`/waiver, unreadable `--lockfile`, no lockfile discovered (without `--allow-no-lockfile`), or a network/TLS error with `--no-fail-open`. The GitHub Action's install step also exits 3 on a checksum mismatch or missing cargo. |

Distinguishing 2 from 3 for the token: an **unset** variable is rejected by the
argument parser before anything runs (exit 2, "required arguments were not
provided"); a variable that is **set but empty** (the classic GitLab
"Protected variable on an unprotected branch" case) reaches the client, which
refuses it with a GitLab-specific hint (exit 3).

## Building locally

```sh
cargo build --release
./target/release/pkgradar --help
cargo test --release
```

TLS uses `rustls-tls-native-roots`, so the binary picks up the host's CA
bundle and doesn't link OpenSSL at runtime.

Linux releases ship two flavours. `*-unknown-linux-musl` is **statically
linked** (a static PIE — no libc dependency at all), so it runs on Alpine and
on older glibc distros alike; `install.sh`, the GitHub Action, and the GitLab
template prefer it. `*-unknown-linux-gnu` is dynamically linked against the
builder's glibc (2.39 on `ubuntu-latest`) and fails on older images with
`needs GLIBC_2.xx`; it is kept as a fallback only. To build the static flavour
yourself:

```sh
rustup target add x86_64-unknown-linux-musl   # apt install musl-tools
cargo build --release --target x86_64-unknown-linux-musl
```

## License

Apache-2.0. See [LICENSE](LICENSE).
