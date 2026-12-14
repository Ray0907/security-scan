# Scanner Contract

Use this reference when planning or running dependency scanners.

## Plan First

Run the bundled planner from the skill directory:

```bash
python3 scripts/scan_plan.py <project-root> [--exclude <relative-path>] --pretty
```

The planner is read-only. It recursively detects projects, skips dependency and build directories,
and emits one record per ecosystem. Repeat `--exclude` for user-requested paths relative to the scan
root, using POSIX separators. Plan schema v2 adds optional `fallback`, `note`, and `evidence`
fields to scanner records. Each record has a working directory, tool, command, and state:

- `ready`: run the exact argument list from the recorded working directory.
- `needs-lockfile`: do not perform a non-reproducible audit; mark the project inconclusive.
- `needs-export`: the manifest cannot be audited reliably without user preparation.
- `inconclusive`: ambiguous or invalid project evidence prevents safe tool selection. The tool and
  command are null; do not run a fallback command. Preserve the reason and report incomplete
  coverage for that project.

For Node.js, conflicting package-manager lockfiles, a `packageManager`/lockfile mismatch, an
unsupported or malformed `packageManager`, or invalid `package.json` data is inconclusive. Do not
replace the planner's package-manager choice with an `npm || yarn || pnpm` fallback.

## Tool Matrix

| Ecosystem | Evidence | Read-only command |
| --- | --- | --- |
| pnpm | `pnpm-lock.yaml` | `pnpm audit --json` |
| Yarn 2+ | `yarn.lock` plus `packageManager` or `.yarnrc.yml` | `yarn npm audit --json --all --recursive` |
| Yarn 1 | `yarn.lock` | `yarn audit --json` |
| npm | `package-lock.json` or `npm-shrinkwrap.json` | `npm audit --json` |
| Bun | `bun.lock` or `bun.lockb` | `bun audit --json` |
| Python requirements | `requirements*.txt` | `pip-audit --format json --no-deps --disable-pip -r <file>` |
| Python locked project | `pylock.*.toml` | `pip-audit --format json --locked .` |
| Node/Python/Rust licenses | detected lockfile | `osv-scanner scan source --lockfile <file> --all-packages --no-resolve --licenses= --format json --config <null-device>` (`osv-scanner-license` record) |
| Lockfile fallback | uv, Poetry, Pipenv, Dart, Elixir, Swift, .NET, Deno | `osv-scanner scan source --lockfile <file> --format json --config <null-device>` |
| Go | `go.mod` | `govulncheck -json ./...` |
| Rust | `Cargo.lock` | `cargo audit --json --file <absolute Cargo.lock>`, run from the home directory |
| PHP | `composer.lock` | `composer audit --locked --format=json --no-plugins --no-scripts` |
| Ruby | `Gemfile.lock` | `bundle-audit check --format json` |
| Java fallback | Maven or Gradle manifest | `trivy fs --format json --scanners vuln --config= --ignorefile= --secret-config= .` |
| Container | `Dockerfile*` or `Containerfile*` | `trivy fs --format json --scanners misconfig --config= --ignorefile= --secret-config= .` |
| Infrastructure as code | Terraform, Compose, or Kubernetes YAML | `trivy fs --format json --scanners misconfig --config= --ignorefile= --secret-config= .` |
| Filesystem secrets | Repository root | `gitleaks dir . --no-banner --redact --report-format json --report-path -` |
| GitHub Actions | `.github/workflows/*.yml` | `zizmor --format json --offline --no-config .github/workflows` |

### Repository-controlled configuration

The planner fails closed on repository execution configuration rather than parsing YAML/TOML:

- `.yarnrc.yml` permits only plain alphanumeric top-level keys and their indented children
  (plus comments, blanks, and an optional initial `---`). It blocks `yarnPath`, `plugins`,
  `injectEnvironmentFiles`, or `.env` anywhere, quoted keys, backslashes, anchors, aliases,
  tags, merge keys, flow collections at line starts, and further document markers. `.yarnrc`
  blocks `yarn-path`, `yarnPath`, or any backslash. Any `.env.yarn` entry (including a directory
  or symlink) blocks Yarn without reading the entry.
- `.cargo/config.toml` and `.cargo/config` block any `audit` or `include`
  substring or `\\u`/`\\U` escape.
- `rust-toolchain.toml` and `rust-toolchain` block `path`, `/`, or any backslash. Ordinary
  release-channel pins and legacy `stable` toolchains remain eligible.

Substring checks are case-insensitive and include comments, so harmless configurations can also
be inconclusive. Execution-config checks include the project directory and every ancestor up to
and including the filesystem root, even above the scan root. Only the directory equal to
`Path.home().resolve()` is skipped (falling back to `Path.home()` if resolution fails): the user's
own global config is trusted, but its descendants and ancestors are still checked. Suppression-file detection retains its existing scan-root/project
scope. Symlinked or unreadable execution configs are inconclusive; config symlinks are not read.
OSV license scans do not invoke Yarn or Cargo and are not blocked by these execution guards.
Composer audits disable plugins and scripts with `--no-plugins --no-scripts`. Normalization
includes both `advisories` and `ignored-advisories` in dependency findings. Version probes run
in `Path.home()`, not the repository cwd or shared temporary directories, because Yarn and Cargo
read ancestor configs. The home directory and its ancestors are assumed to be user- or root-owned.

Two ignore configurations are bypassed rather than detected. `cargo audit` reads
`.cargo/audit.toml` only from its working directory, so the plan passes an absolute `--file` and
the runner starts it in `Path.home()`; run it from there when executing a plan by hand. OSV
commands end with `--config <null-device>` (`os.devnull`), which replaces every per-directory
`osv-scanner.toml`. A repository ignore list or `PackageOverrides` entry therefore cannot turn
either scanner clean. Trivy commands pass `--config= --ignorefile= --secret-config=`; the empty
values disable `trivy.yaml` and `.trivyignore` loading on Trivy 0.75.0 or later only, so the
suppression note below is still recorded for older versions. Zizmor runs with `--no-config`, which
skips every `zizmor.yml`. Inline markers (`trivy:ignore`, `# zizmor: ignore[...]`) still apply.

**Not covered:** pnpm `.pnpmfile.cjs` and other pnpm configuration, Go cgo directives, Corepack
`packageManager` URLs, and Bundler configuration are not inspected by this guard. Neither are environment/global
configuration or changes after planning; this guard is not a sandbox.

These suppression files are surfaced as notes and evidence, without blocking scans:

| Tool | Directory | Files confirmed by installed tool help |
| --- | --- | --- |
| Gitleaks | scan root | `.gitleaksignore`, `.gitleaks.toml` (`gitleaks --help`) |
| Trivy | project directory | `.trivyignore`, `trivy.yaml` (`trivy fs --help`) |
| Semgrep (`--semgrep`) | scan root | `.semgrepignore` (`semgrep scan --help`) |

Existing notes are retained. Notes reach run metadata, normalized scanner entries, and the
Markdown **Not Covered** section, even when a scanner is clean or has another reason. A clean
result with repository suppression configuration may omit findings. Other tools' default
suppression filenames have not been confirmed from local help and are not detected here.

For npm and pnpm, a project-level `.npmrc` with a default `registry` assignment, or a symlinked
or unreadable `.npmrc`, adds a warning and lists the file as evidence in the plan. The check is
case-insensitive and allows quoted keys and inline comments before the equals sign. It does not
interpret INI sections, so an assignment under a section may warn even if it does not set the
default registry. Registry-prefixed settings such as `registry-supports-time-field`, scoped
registries, and auth entries do not trigger the warning. Audits still use their configured
registry; overriding it could disclose private package names.

Schema v2 always includes one root-level gitleaks record. Planner exclusions do not apply inside
gitleaks; use `.gitleaksignore` or tool configuration. Zizmor runs offline audits only, and IaC
records list at most ten evidence filenames.

Important limitations:

- A bare `package.json`, `pyproject.toml`, or `Cargo.toml` is not a reproducible vulnerability
  inventory. Do not resolve and install an untrusted project merely to make it scannable.
- `pip-audit` without a path or `-r` audits the ambient Python environment; never use that as the
  project result. Requirements scans use `--no-deps --disable-pip`, so every audited dependency
  must be explicitly pinned in the file; report omitted transitive pins as incomplete inventory.
- `Pipfile.lock` is not directly supported by `pip-audit`. Ask the user to export a requirements
  file or use an explicitly approved fallback.
- For `uv.lock`, ask the user to run
  `uv export --format requirements-txt --output-file requirements.txt`. For `poetry.lock`, ask for
  `poetry export -f requirements.txt --output requirements.txt`, then rescan.
- A Dockerfile or Containerfile scan checks configuration only. Do not claim image vulnerability
  coverage unless
  the user supplies a built image and authorizes an image scan.
- `govulncheck` may not provide a severity. Preserve `unknown`; never invent a CVSS value.
- pnpm 11 reports GHSA identifiers from its registry endpoint. Do not relabel them as CVEs without
  a verified alias.
- `bundler-audit` depends on a local advisory database. Record its freshness; ask before updating
  it, and mark stale or missing data as inconclusive.
- License lookup uses **deps.dev over the network**; `--offline` cannot retrieve licenses (exit 127).
  This is the same network dependency as the existing OSV vulnerability fallback, not an offline
  audit. `--no-resolve` limits Python to explicitly pinned requirements; `--licenses=` disables
  OSV's allowlist verdict; `--all-packages` returns permissive packages too. A license lookup
  failure is inconclusive, never clean; vulnerability-only exit 1 with valid license JSON is not
  a license failure. License findings do not map to OWASP 2025.
- OSV's license JSON omits provenance and may falsely assign a public package's license to a
  same-named local/workspace package. Normalization re-reads the original lockfile: only registry
  `source` entries in Cargo.lock, registry-tarball `resolved` entries in npm package-locks, and
  pinned `name==version` requirements are trusted. Local or unpinned entries are not reported as
  licensed; requirements with unpinned or path/git references are not sent to OSV at planning time.
  Coverage is inconclusive. Keep the original lockfile unchanged and available through
  normalization; it is not copied into evidence. If unavailable, do not claim clean coverage. Other Node/Python lockfile
  formats currently lack a safe local-package provenance filter and remain inconclusive, even if
  the scanner runs; symlinked lockfiles are not sent to OSV. Other ecosystems are explicitly marked
  unsupported.

### Runtime versions

`scripts/check_runtime.py` checks the Node.js and PHP versions that a repository declares. It reads
`.nvmrc`, `.node-version`, `package.json` `engines.node`, `composer.json` `require.php`, and
`FROM node:` / `FROM php:` lines in `Dockerfile*` and `Containerfile*`. The plan item has
`kind: runtime`, `tool: runtime-versions`, and `coverage: declared-version-only`.

- Coverage is **declared-version-only**. The deployed runtime can differ from the declared one.
- An exact pin (`22.4.0`, `php:8.3.30-fpm`) is compared with the feed. A range (`>=20`, `^8.2`) or
  a floating tag (`node:22`) never becomes a vulnerability finding. Ranges and unresolvable values
  (`lts/*`, `${ARG}`, no tag) are `inconclusive` with a reason in the scanner record.
- An end-of-life major (Node) or branch (PHP) is reported even for a floating tag, because every
  patch of that line is unsupported.
- Node uses the `nodejs/security-wg` core advisory feed and the Node release schedule. A finding
  is CVE-matched. An advisory limited to one platform gets `low` confidence.
- PHP uses `php.net` release data, which has no CVE mapping. A pin older than any security-tagged
  release of its branch is `behind-security-release`. Do not attach CVE numbers to it.
- The check fetches feeds at scan time. The output records the feed URL, fetch time, and sha256.
  A failed fetch gives state `failed`, never clean. `--fixtures DIR` reads the same feeds from
  files for offline and test runs.
- The scanner record shows Python's version as `tool_version`, because the check runs as a Python
  script.

## Evidence Runner

Execute a saved plan without a shell:

```bash
python3 scripts/run_plan.py plan.json --out scan-evidence [--semgrep] [--jobs N]
```

`--jobs` runs distinct tools concurrently (default 1, sequential). Records that share the same
tool always run one at a time in plan order, even with `--jobs` set higher. This is a precaution,
not a confirmed fix for every version: Trivy documents that its default BoltDB cache uses file
locks and multiple processes on the same cache directory are unsupported, and cargo-audit updates
a local advisory-database clone. Concurrent `trivy fs --scanners misconfig` runs against the local
policy cache did not reproduce a lock error in manual testing (Trivy 0.74.0), but the constraint
stays because the failure mode is documented upstream and the cost of serializing same-tool records
is low. `run.json` records stay in original plan order regardless of `--jobs`.

`--semgrep` appends a root-level `p/owasp-top-ten` code scan to the saved plan records. The runner
writes `run.json` schema v1 with the plan root, timestamps, Git commit/branch/dirty
state, and one execution record per selected planner record. Each record includes command, working
directory, tool version, exit code, duration, execution state, reason, and redaction count. Raw
redacted evidence is stored as:

```text
scan-evidence/
├── run.json
└── NN-kind-path/
    ├── meta.json
    ├── stderr.txt
    └── stdout.txt
```

Scanner output, tool versions, and Git metadata are decoded as UTF-8 with replacement for bad
bytes. Redaction checks `sk-` case-sensitively and only outside alphanumeric words; URL
credential matching stops at double quotes and path separators.

Scanners and version probes inherit the caller's environment with three overrides:
`COREPACK_ENABLE_NETWORK=0` and `COREPACK_ENV_FILE=0`, so a pnpm or Yarn shim never downloads a
package manager and ignores a repository `.corepack.env`, and `GOTOOLCHAIN=local`, so `go.mod`
cannot make `govulncheck` fetch another Go toolchain. A package-manager version that Corepack has
not cached, or a `go.mod` that needs a newer Go than the installed one, therefore ends as
`failed` instead of triggering a download.

Execution states are `ran`, `skipped`, and `failed`; finding classification remains a separate
step. The runner refuses a non-empty evidence directory unless `--force` is explicit. Normalize
saved evidence with `scripts/normalize_findings.py`; malformed or empty output from a ran scanner
is classified as `failed`, not clean.

## Classify Results

Capture stdout, stderr, exit code, command, working directory, duration, and tool version. Parse
machine-readable output before classifying the run:

- Valid output with findings: `findings`, even if the process exits non-zero.
- Valid output with no findings: `clean` for that scanner and scope only.
- Invalid or truncated output, timeout, network error, or unexpected exit: `failed`.
- Tool unavailable: `skipped`.
- Missing lockfile, unsupported manifest, or stale data: `inconclusive`.

Never discard stderr with `2>/dev/null`. Never merge output from different package managers.

## Semgrep

Use the community ruleset for pattern coverage:

```bash
semgrep scan --config p/owasp-top-ten --json --metrics=off <project-root>
```

Registry rules change over time. Record the Semgrep version, ruleset name, scan date, and rule IDs.
Do not describe this ruleset as complete OWASP 2025 coverage. Pass `--semgrep` to the evidence
runner to execute and save this command with the other scanner records. Without `semgrep login`,
Semgrep may return `requires login` instead of source lines; reports record the snippet as omitted.

## Verified Versions

The real-output parser fixtures were captured on 2026-09-16.

| Tool | Verified version | Command |
| --- | --- | --- |
| npm | 11.19.1 | `npm audit --json` |
| pnpm | 10.30.3 | `pnpm audit --json` |
| Yarn | 1.22.22 | `yarn audit --json` |
| Bun | 1.3.11 | `bun audit --json` |
| pip-audit | 2.10.1 | `pip-audit --format json --no-deps --disable-pip -r requirements.txt` |
| govulncheck | 1.8.0 | `govulncheck -json ./...` |
| cargo-audit | 0.22.2 | `cargo audit --json` |
| Composer | 2.10.3 | `composer audit --locked --format=json` |
| bundler-audit | 0.9.3 | `bundle-audit check --format json` |
| Trivy | 0.74.0 | `trivy fs --format json --scanners misconfig .` |
| OSV-Scanner | 2.6.0 | `osv-scanner scan source --lockfile uv.lock --format json` |
| Semgrep | 1.176.0 | `semgrep scan --config p/owasp-top-ten --json --metrics=off .` |
| Gitleaks | 8.30.1 | `gitleaks dir . --no-banner --redact --report-format json --report-path -` |
| zizmor | 1.30.1 | `zizmor --format json --offline .github/workflows` |

## Missing Tools

Offer official installation options, but do not execute them without approval:

```bash
pipx install semgrep
uv tool install semgrep
uv tool install pip-audit
go install golang.org/x/vuln/cmd/govulncheck@latest
cargo install cargo-audit
gem install bundler-audit
brew install trivy
brew install osv-scanner gitleaks zizmor
cargo install zizmor
uv tool install zizmor
```

Composer, Bun, and the relevant Node package manager are expected to come from the project
toolchain. Choose one supported Zizmor installation method; do not install it three times.
Avoid remote-script pipelines such as `curl ... | sh`.

## NVD Enrichment

Use the [NVD CVE API](https://nvd.nist.gov/developers/vulnerabilities) only for verified CVE IDs.
The `cveId` parameter is deprecated; use comma-separated `cveIds`, at most 100 per request. Without
an API key, limit requests to 5 per rolling 30 seconds and wait at least 6 seconds between calls.

Use `curl --fail --show-error --silent`, validate the JSON response, cache results for the scan, and
handle 403/429/5xx responses. Pass an API key through the `apiKey` header and never print it. If NVD
is unavailable, keep the original advisory result and mark enrichment failed rather than removing
the finding.
