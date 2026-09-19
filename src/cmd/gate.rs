use anyhow::{anyhow, Result};
use clap::Args;
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use crate::client::{AuthRejected, BlockedItem, Client, GateResponse};
use crate::cmd::CommonArgs;
use crate::config;
use crate::lockfile::{self, Ecosystem};

#[derive(Args, Debug)]
pub struct GateArgs {
    /// One or more package specs, e.g. `lodash@4.17.21` (npm),
    /// `requests==2.31.0` (PyPI), or `rails@8.0.0` (RubyGems with
    /// --ecosystem rubygems). Ecosystem is inferred from the version
    /// separator (`==` → PyPI) unless `--ecosystem` overrides.
    /// Optional when `--lockfile` is provided.
    #[arg(num_args = 0..)]
    pub specs: Vec<String>,

    /// Force the ecosystem for positional specs. npm, rubygems,
    /// cargo, and maven all use the `name@version` format so when
    /// ambiguous, this is how you disambiguate (maven specs are
    /// `groupId:artifactId@version`).
    #[arg(long, value_parser = ["npm", "pypi", "rubygems", "cargo", "maven", "nuget", "composer"])]
    pub ecosystem: Option<String>,

    /// Block when a spec's risk is at or above this level. Overrides the
    /// `fail_on` value in `.pkgradar.yml` if both are present.
    #[arg(long, value_parser = ["high", "review", "low"])]
    pub fail_on: Option<String>,

    /// Opt in to ALSO failing the build on known-vulnerability advisories
    /// (plain CVEs) at or above this severity. Off by default — advisories
    /// are shown as warnings but don't block, because a vulnerable-but-
    /// legitimate dependency is not a supply-chain attack. Use this if you
    /// want npm-audit-style CVE gating in the same step.
    #[arg(long, value_parser = ["low", "moderate", "high", "critical"])]
    pub fail_on_cve: Option<String>,

    /// Path to a lockfile to gate. Repeatable — pass `--lockfile` multiple
    /// times for a polyglot/monorepo (e.g. `--lockfile frontend/package-lock.json
    /// --lockfile api/requirements.txt`). When omitted (and no positional
    /// specs are given), PkgRadar RECURSIVELY DISCOVERS every supported
    /// lockfile in the working tree and gates them all.
    #[arg(long)]
    pub lockfile: Vec<PathBuf>,

    /// Path to a `.pkgradar.yml` config file. Defaults to `.pkgradar.yml`
    /// in the current directory if it exists.
    #[arg(long)]
    pub config: Option<String>,

    /// Disable fail-open behaviour: any API error (timeout, network, 5xx)
    /// will exit 3 instead of 0. Default is fail-open enabled.
    #[arg(long)]
    pub no_fail_open: bool,

    /// Print a row for every package, including passes. Default output is
    /// summary-first (counts + a clear verdict + only blocked/review/CVE
    /// rows) to keep CI logs readable.
    #[arg(long)]
    pub verbose: bool,

    /// Exit 0 (with a loud notice) instead of erroring when discovery finds
    /// NO supported lockfile. For blanket/group rollouts (e.g. a GitLab
    /// `include:` across many repos) where some repos legitimately have no
    /// dependencies to scan. Recursive discovery already finds nested
    /// lockfiles, so this only triggers when there's genuinely nothing in a
    /// supported ecosystem — and it's logged, not silent.
    #[arg(long)]
    pub allow_no_lockfile: bool,

    /// Gate only entries ADDED or version-bumped versus this git ref (e.g. the
    /// merge-request target). Requires git on PATH and the ref fetched. When the
    /// ref can't be resolved, falls back to gating the full lockfile with a warning.
    #[arg(long)]
    pub baseline: Option<String>,

    #[command(flatten)]
    pub common: CommonArgs,
}

/// Bucket of specs that all hit the same `/gate/{ecosystem}` endpoint.
struct EcosystemBucket {
    specs: Vec<String>,
    allowlisted: HashSet<String>,
}

pub async fn run(args: GateArgs) -> Result<i32> {
    let cfg_path = config::resolve_path(args.config.as_deref());
    let cfg = config::load(cfg_path.as_deref())?;

    // Validate + compile waivers up front so a bad waiver fails loudly (not
    // silently ignored). A waiver with no expiry never lapses — warn.
    let compiled_waivers: Vec<crate::waiver::CompiledWaiver> = cfg
        .waivers
        .iter()
        .map(crate::waiver::CompiledWaiver::compile)
        .collect::<Result<_, _>>()
        .map_err(|e| anyhow!("invalid waiver in .pkgradar.yml: {e}"))?;
    for w in &compiled_waivers {
        if w.expires_day.is_none() && !args.common.quiet {
            eprintln!(
                "pkgradar: waiver for \"{}\" has no expiry; it will never lapse.",
                w.package
            );
        }
    }

    let fail_on = args
        .fail_on
        .clone()
        .or_else(|| cfg.fail_on.clone())
        .unwrap_or_else(|| "high".to_string());

    // Off unless explicitly requested (flag or config). When unset, the
    // server treats advisories as informational only.
    let fail_on_cve = args.fail_on_cve.clone().or_else(|| cfg.fail_on_cve.clone());

    let timeout_ms = if args.common.timeout_ms != 60000 {
        args.common.timeout_ms
    } else {
        cfg.timeout_ms.unwrap_or(args.common.timeout_ms)
    };

    let fail_open = if args.no_fail_open {
        false
    } else {
        cfg.fail_open.unwrap_or(true)
    };

    let allow: HashSet<String> = cfg.allowlist.iter().cloned().collect();

    // Collect all candidate (ecosystem, spec) pairs, deduplicate, drop
    // allowlisted specs, and finally bucket them per ecosystem.
    let mut seen: HashSet<(Ecosystem, String)> = HashSet::new();
    let mut buckets: BTreeMap<Ecosystem, EcosystemBucket> = BTreeMap::new();
    // Count specs dropped as duplicates (same eco+name@version seen twice,
    // typically overlap between two lockfiles) so the summary can report
    // "N unique (M deduplicated)" instead of silently shrinking the count.
    let mut duplicates = 0usize;

    let mut record = |eco: Ecosystem, spec: String| {
        if spec.is_empty() {
            return;
        }
        let bucket = buckets.entry(eco).or_insert_with(|| EcosystemBucket {
            specs: Vec::new(),
            allowlisted: HashSet::new(),
        });
        if allow.contains(&spec) {
            bucket.allowlisted.insert(spec);
            return;
        }
        if seen.insert((eco, spec.clone())) {
            bucket.specs.push(spec);
        } else {
            duplicates += 1;
        }
    };

    // Positional CLI specs + watchlist: --ecosystem flag wins; else
    // classify by version separator format. RubyGems shares the
    // `name@version` shape with npm so without the flag we'd
    // ambiguously route to npm by default.
    let cli_ecosystem = args.ecosystem.as_deref().and_then(|e| match e {
        "npm" => Some(Ecosystem::Npm),
        "pypi" => Some(Ecosystem::Pypi),
        "rubygems" => Some(Ecosystem::Rubygems),
        "cargo" => Some(Ecosystem::Cargo),
        "maven" => Some(Ecosystem::Maven),
        "nuget" => Some(Ecosystem::Nuget),
        "composer" => Some(Ecosystem::Composer),
        _ => None,
    });
    for raw in args.specs.iter().chain(cfg.watchlist.iter()) {
        let (eco, spec) = if let Some(forced) = cli_ecosystem {
            (forced, raw.trim().to_string())
        } else {
            classify_cli_spec(raw)
        };
        record(eco, spec);
    }
    // Resolve which lockfiles to read:
    //   - explicit `--lockfile` (one or more)  -> exactly those (a bad path
    //     is a hard error; the user named it).
    //   - else if positional specs were given  -> none (specs-only mode).
    //   - else                                 -> recursively discover every
    //     supported lockfile in the tree. This is what stops the silent
    //     "green pass over a near-empty root lockfile" footgun: a polyglot
    //     repo (frontend/package-lock.json + api/requirements.txt) is fully
    //     covered without N hand-written steps.
    let explicit_lockfiles = !args.lockfile.is_empty();
    let specs_only = args
        .specs
        .iter()
        .chain(cfg.watchlist.iter())
        .next()
        .is_some();
    let discovery_mode = !explicit_lockfiles && !specs_only;

    let lockfiles: Vec<PathBuf> = if explicit_lockfiles {
        args.lockfile.clone()
    } else if discovery_mode {
        lockfile::discover(Path::new("."), 8)
    } else {
        Vec::new()
    };

    // Discovery that finds nothing is an ERROR, not a pass. A silent exit-0
    // on zero coverage is indistinguishable from "your project is clean" —
    // the exact failure mode that hid a polyglot repo's whole surface.
    if discovery_mode && lockfiles.is_empty() {
        let msg = "no supported lockfile found in the working tree (searched recursively). \
             Supported: package-lock.json, pnpm-lock.yaml, yarn.lock, requirements.txt, \
             Pipfile.lock, poetry.lock, uv.lock, pdm.lock, Gemfile.lock, Cargo.lock, \
             pom.xml, packages.lock.json, packages.config, project.assets.json, composer.lock.";
        if args.allow_no_lockfile {
            // Blanket-rollout escape hatch: nothing in a supported ecosystem
            // to gate. Skip loudly (not a silent green) and pass.
            eprintln!("pkgradar: {msg} Nothing to gate — skipping (--allow-no-lockfile).");
            return Ok(0);
        }
        return Err(anyhow!(
            "{msg} Pass --lockfile <path> (repeatable), give explicit specs, or set \
             --allow-no-lockfile to skip repos with no dependencies."
        ));
    }

    // Diff mode: only gate entries new vs a baseline git ref (MR pipelines).
    // Resolve the ref ONCE; an unresolvable ref degrades to absolute mode so we
    // never silently skip scanning. Resolve from the first lockfile's directory
    // (where baseline_entries also runs git) so a nested/explicit-lockfile repo
    // isn't falsely reported unresolvable; fall back to the CWD.
    let git_cwd = lockfiles
        .first()
        .and_then(|p| p.parent())
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let diff_ref: Option<String> = match args.baseline.as_deref() {
        Some(r) if crate::baseline::ref_is_resolvable_in(git_cwd, r) => Some(r.to_string()),
        Some(r) => {
            eprintln!(
                "pkgradar: --baseline {r} could not be resolved (git missing or ref not \
                 fetched); gating the full lockfile instead."
            );
            None
        }
        None => None,
    };

    // Parse each lockfile and print its resolved path + spec count, so
    // coverage is explicit rather than deduced from a final tally.
    let mut lockfiles_parsed = 0usize;
    for path in &lockfiles {
        match lockfile::parse(path) {
            Ok(entries) => {
                lockfiles_parsed += 1;
                let n = entries.len();
                // In diff mode, keep only entries new vs the baseline for THIS lockfile.
                let gated: Vec<lockfile::LockfileEntry> = if let Some(r) = diff_ref.as_deref() {
                    match crate::baseline::baseline_entries(r, path) {
                        crate::baseline::BaselineOutcome::Entries(base) => {
                            crate::baseline::new_entries(&entries, &base)
                        }
                        crate::baseline::BaselineOutcome::Unreadable => {
                            eprintln!(
                                "pkgradar: couldn't read {} at {r}; gating all of it.",
                                path.display()
                            );
                            entries.clone()
                        }
                    }
                } else {
                    entries.clone()
                };
                if !args.common.quiet {
                    // stdout (not stderr) so the whole human narrative —
                    // lockfile lines, summary, verdict — is one ordered
                    // stream. Mixing stdout+stderr races under CI buffering
                    // (verdict could print before the summary).
                    if diff_ref.is_some() {
                        println!(
                            "pkgradar: {} — {} package(s) ({} new vs baseline)",
                            path.display(),
                            n,
                            gated.len()
                        );
                    } else {
                        println!("pkgradar: {} — {} package(s)", path.display(), n);
                    }
                }
                for entry in gated {
                    record(eco_from_lockfile(entry.ecosystem), entry.spec());
                }
            }
            Err(err) => {
                if explicit_lockfiles {
                    // The user named this file; refusing to parse it is a
                    // hard error, not a silent skip.
                    return Err(err.context(format!("lockfile {}", path.display())));
                }
                // Discovered (not user-named): a stray/unsupported file
                // shouldn't fail the whole run — warn and move on.
                eprintln!("pkgradar: skipping {} ({err:#})", path.display());
            }
        }
    }

    if let Some(r) = diff_ref.as_deref() {
        if !args.common.quiet {
            let new_total: usize = buckets.values().map(|b| b.specs.len()).sum();
            println!("pkgradar: diff mode — gating only changes vs {r} ({new_total} new spec(s)).");
        }
    }

    let total_specs: usize = buckets.values().map(|b| b.specs.len()).sum();
    let total_allowlisted: usize = buckets.values().map(|b| b.allowlisted.len()).sum();
    if total_specs == 0 {
        if diff_ref.is_some() {
            // Diff mode with zero new specs = a clean MR that adds/bumps no
            // dependencies. That's the success case, not a filtering failure.
            if !args.common.quiet {
                println!(
                    "pkgradar: diff mode — no new or version-bumped dependencies vs \
                     baseline. Nothing to gate."
                );
            }
        } else {
            // Reached only via explicit --lockfile / specs that resolved to
            // nothing gateable: either every entry was allowlisted in
            // .pkgradar.yml, or all were filtered (git/file/workspace refs,
            // etc.). Say which; discovery-found-nothing already errored.
            eprintln!("pkgradar: {}", nothing_to_gate_message(total_allowlisted));
        }
        return Ok(0);
    }

    let client = Client::new(args.common.base_url, args.common.token, timeout_ms)?;
    let mut combined_allowed = true;
    let mut combined_blocked: Vec<BlockedItem> = Vec::new();
    let mut combined_reports: Vec<Value> = Vec::new();
    let mut waived: Vec<WaivedItem> = Vec::new();
    let mut last_fail_on = fail_on.clone();

    // The gate endpoint caps each request at GATE_BATCH specs (tuned to the
    // server-side scan concurrency + the per-request timeout), so a real
    // lockfile must be sent in chunks. Sending the whole bucket in one call
    // previously tripped a 413 and — with fail-open — silently passed the
    // entire build unchecked.
    const GATE_BATCH: usize = 25;
    // When a batch call fails (typically a cold cargo/maven batch exceeding
    // the request timeout on a busy server), retry by HALVING it down to
    // this size before fail-opening. A slow 25-batch becomes 12+13 — usually
    // both succeed — so worst-case unchecked coverage drops from a whole
    // batch to <=MIN. Without this, fail-open silently skips all 25 (a
    // partial "green" that looks fully checked).
    const MIN_RETRY_CHUNK: usize = 5;
    // Bound total splits per run so a HARD outage (every call failing) fails
    // open fast instead of fanning each batch into ~log2(N) doomed retries
    // and making CI hang. Generous enough to rescue several slow batches.
    let mut split_budget: i32 = 16;
    let mut fail_open_skipped = 0usize;
    // Accumulate the server's quota-exhausted fail-open signal across batches:
    // the per-batch counts sum, and we keep the first notice seen (they're all
    // the same templated string). The merged result carries this so the
    // renderer can warn — otherwise a green gate that scanned NOTHING new
    // (every new dep skipped on quota) goes by silently.
    let mut combined_quota_exhausted: u64 = 0;
    let mut combined_notice: Option<String> = None;
    let mut combined_skipped_via_allowlist: Vec<String> = Vec::new();
    for (ecosystem, bucket) in &buckets {
        if bucket.specs.is_empty() {
            continue;
        }
        // LIFO work queue: a failed large chunk is split and re-queued.
        let mut queue: Vec<Vec<String>> =
            bucket.specs.chunks(GATE_BATCH).map(<[_]>::to_vec).collect();
        while let Some(chunk) = queue.pop() {
            let response = match client
                .gate(ecosystem.as_str(), &chunk, &fail_on, fail_on_cve.as_deref())
                .await
            {
                Ok(r) => r,
                Err(err) => {
                    // A rejected token is a config error, not a transient
                    // outage — NEVER fail-open on it (that's how a wrong token
                    // passes a build having scanned nothing). Abort the whole
                    // gate loudly so the failure is impossible to miss.
                    if err.downcast_ref::<AuthRejected>().is_some() {
                        return Err(err.context(
                            "gate aborted — API token rejected; NOTHING was scanned. \
                             Fix PKGRADAR_TOKEN (re-copy from the dashboard; watch for a \
                             stray newline). Not fail-opened: an invalid token is a \
                             configuration error, not a transient outage.",
                        ));
                    }
                    if chunk.len() > MIN_RETRY_CHUNK && split_budget > 0 {
                        // Slow/large batch — retry smaller rather than skip.
                        split_budget -= 1;
                        let mid = chunk.len() / 2;
                        if !args.common.quiet {
                            eprintln!(
                                "pkgradar: {} batch of {} failed ({err:#}); retrying as {}+{}.",
                                ecosystem.as_str(),
                                chunk.len(),
                                mid,
                                chunk.len() - mid
                            );
                        }
                        queue.push(chunk[mid..].to_vec());
                        queue.push(chunk[..mid].to_vec());
                        continue;
                    } else if fail_open {
                        eprintln!(
                            "pkgradar: gate call for {} ({} spec(s)) failed ({err:#}); \
                             fail-open enabled — these specs were NOT checked. Other batches \
                             still gate. Set `fail_open: false` / --no-fail-open to fail instead.",
                            ecosystem.as_str(),
                            chunk.len()
                        );
                        fail_open_skipped += chunk.len();
                        continue;
                    } else {
                        return Err(err);
                    }
                }
            };
            if !response.allowed {
                combined_allowed = false;
            }
            last_fail_on = response.fail_on.clone();
            combined_quota_exhausted += response.quota_exhausted.unwrap_or(0);
            // Keep the first NON-quota notice verbatim (e.g. "<eco> support is
            // in progress"). The quota notice is NOT copied: the server
            // templates it per 25-spec batch ("10 not scanned"), so echoing
            // the first one under a summed quota_exhausted of 115 lied. It is
            // rebuilt from the summed count when building `merged` below.
            if combined_notice.is_none() && response.quota_exhausted.unwrap_or(0) == 0 {
                combined_notice = response.notice.clone();
            }
            combined_skipped_via_allowlist.extend(response.skipped_via_allowlist);
            // Tag each report with its ecosystem if the server didn't (for
            // older API versions that didn't echo the field back).
            for mut r in response.reports {
                if r.get("ecosystem").is_none() {
                    if let Some(obj) = r.as_object_mut() {
                        obj.insert(
                            "ecosystem".to_string(),
                            Value::String(ecosystem.as_str().to_string()),
                        );
                    }
                }
                combined_reports.push(r);
            }
            combined_blocked.extend(response.blocked);
        }
    }
    if fail_open_skipped > 0 {
        // GitHub Actions surfaces `::warning::` lines in the run summary, so a
        // partial (fail-open) result is impossible to miss — it won't hide
        // behind a green check. This is the visibility the "gate runs
        // fail-open" concern is really about.
        println!(
            "::warning::PkgRadar ran in fail-open mode: {fail_open_skipped} package(s) were NOT \
             checked (API error/timeout) and were allowed. Set fail-open: false / --no-fail-open \
             to fail the build on scanner errors instead."
        );
        eprintln!(
            "pkgradar: WARNING — {fail_open_skipped} package(s) not checked (fail-open); \
             coverage is partial."
        );
    }

    // Apply waivers post-response: downgrade matched blocked items (still
    // reported, not failing). allowlist already bypassed before the scan.
    if !compiled_waivers.is_empty() {
        let today = crate::waiver::today_days();
        let eco_of: std::collections::HashMap<String, String> = combined_reports
            .iter()
            .filter_map(|r| {
                Some((
                    r.get("target")?.as_str()?.to_string(),
                    r.get("ecosystem")?.as_str()?.to_string(),
                ))
            })
            .collect();
        let (still, waived_items, expired_hits) =
            apply_waivers(combined_blocked, &eco_of, &compiled_waivers, today);
        for hit in &expired_hits {
            let w = &compiled_waivers[hit.waiver_idx];
            eprintln!(
                "pkgradar: waiver for \"{}\" expired {}; re-blocking {}.",
                w.package,
                w.expires_str.as_deref().unwrap_or("?"),
                hit.target
            );
        }
        combined_blocked = still;
        // Waivers may only relax a block (false->true), never override an
        // unrelated verdict — guard on the prior state actually being a block.
        if !combined_allowed && !waived_items.is_empty() && combined_blocked.is_empty() {
            combined_allowed = true;
        }
        waived = waived_items;
    }
    let merged = GateResponse {
        allowed: combined_allowed,
        fail_on: last_fail_on,
        blocked: combined_blocked,
        reports: combined_reports,
        quota_exhausted: if combined_quota_exhausted > 0 {
            Some(combined_quota_exhausted)
        } else {
            None
        },
        notice: if combined_quota_exhausted > 0 {
            Some(quota_notice(combined_quota_exhausted))
        } else {
            combined_notice
        },
        skipped_via_allowlist: combined_skipped_via_allowlist,
    };

    match args.common.format.as_str() {
        "json" => println!(
            "{}",
            serde_json::to_string_pretty(&render_json(&merged, &waived))?
        ),
        _ => render_text(
            &merged,
            &waived,
            args.verbose,
            total_allowlisted,
            lockfiles_parsed,
            duplicates,
        ),
    }

    Ok(if merged.allowed { 0 } else { 1 })
}

/// Maps lockfile ecosystem enum to the CLI's local enum. (They share a
/// shape but live in different modules so the renderer can stay
/// agnostic.)
fn eco_from_lockfile(eco: Ecosystem) -> Ecosystem {
    eco
}

/// Classify a bare CLI spec by its version separator: `==` → PyPI,
/// otherwise npm-style `@`. Conservative — anything ambiguous falls back
/// to npm so existing v0.1.0 invocations keep working.
fn classify_cli_spec(raw: &str) -> (Ecosystem, String) {
    let trimmed = raw.trim().to_string();
    if trimmed.contains("==") {
        (Ecosystem::Pypi, trimmed)
    } else {
        (Ecosystem::Npm, trimmed)
    }
}

fn render_json(response: &GateResponse, waived: &[WaivedItem]) -> Value {
    serde_json::json!({
        "allowed": response.allowed,
        "fail_on": response.fail_on,
        "blocked": response.blocked.iter().map(blocked_to_json).collect::<Vec<_>>(),
        "waived": waived.iter().map(waived_to_json).collect::<Vec<_>>(),
        "decisions": response.reports.iter().map(report_to_decision).collect::<Vec<_>>(),
        // Surface the coverage gap in machine-readable output too, so a JSON
        // consumer (a CI step parsing the result) sees the quota fail-open
        // rather than just a green `allowed: true`.
        "quota_exhausted": response.quota_exhausted.unwrap_or(0),
        "unscanned": unscanned_report_count(response),
        "notice": response.notice,
        "skipped_via_allowlist": response.skipped_via_allowlist,
    })
}

fn waived_to_json(w: &WaivedItem) -> Value {
    serde_json::json!({
        "target": w.item.target,
        "ecosystem": w.eco,
        "risk": w.item.risk,
        "score": w.item.score,
        "reason": w.reason,
        "reviewer": w.reviewer,
        "expires": w.expires,
    })
}

fn blocked_to_json(b: &BlockedItem) -> Value {
    serde_json::json!({
        "target": b.target,
        "risk": b.risk,
        "score": b.score,
        "summary": b.summary,
    })
}

fn report_to_decision(report: &Value) -> Value {
    serde_json::json!({
        "target": report.get("target").and_then(Value::as_str),
        "ecosystem": report.get("ecosystem").and_then(Value::as_str),
        "risk": report.get("risk").and_then(Value::as_str),
        "score": report.get("score").and_then(Value::as_u64),
    })
}

/// A blocked item that a waiver downgraded — still scanned + reported, not
/// failing. Carries the resolved ecosystem + the waiver's metadata for output.
pub struct WaivedItem {
    pub item: crate::client::BlockedItem,
    pub eco: String,
    pub reason: String,
    pub reviewer: Option<String>,
    pub expires: Option<String>,
}

/// An expired-waiver hit, for the stderr warning.
pub struct ExpiredHit {
    pub waiver_idx: usize,
    pub target: String,
}

/// Partition blocked items into (still-blocked, waived, expired-hits) using the
/// compiled waivers. `eco_of` maps a target to its ecosystem (from the reports).
pub fn apply_waivers(
    blocked: Vec<crate::client::BlockedItem>,
    eco_of: &std::collections::HashMap<String, String>,
    waivers: &[crate::waiver::CompiledWaiver],
    today: i64,
) -> (
    Vec<crate::client::BlockedItem>,
    Vec<WaivedItem>,
    Vec<ExpiredHit>,
) {
    use crate::waiver::{decide, split_target, WaiverOutcome};
    let mut still = Vec::new();
    let mut waived = Vec::new();
    let mut expired = Vec::new();
    for item in blocked {
        let (name, version) = split_target(&item.target);
        match decide(name, version, waivers, today) {
            WaiverOutcome::Applied(i) => {
                let w = &waivers[i];
                let eco = eco_of
                    .get(&item.target)
                    .cloned()
                    .unwrap_or_else(|| "?".to_string());
                waived.push(WaivedItem {
                    eco,
                    reason: w.reason.clone(),
                    reviewer: w.reviewer.clone(),
                    expires: w.expires_str.clone(),
                    item,
                });
            }
            WaiverOutcome::Expired(i) => {
                expired.push(ExpiredHit {
                    waiver_idx: i,
                    target: item.target.clone(),
                });
                still.push(item);
            }
            WaiverOutcome::NoMatch => still.push(item),
        }
    }
    (still, waived, expired)
}

/// Count reports the server couldn't actually scan: `risk:"unscanned"`
/// (quota exhausted, fail-open) or `risk:"error"` (scanner failure). These
/// are the silent-green cases — the gate is GREEN but coverage is partial.
fn unscanned_report_count(response: &GateResponse) -> usize {
    response
        .reports
        .iter()
        .filter(|r| {
            matches!(
                r.get("risk").and_then(Value::as_str),
                Some("unscanned") | Some("error")
            )
        })
        .count()
}

/// Whether the gate result has any "scanned nothing" coverage gap that must be
/// surfaced LOUDLY even though the gate may be green: the server reported a
/// quota-exhausted count, or any report came back unscanned/errored.
fn has_coverage_gap(response: &GateResponse) -> bool {
    response.quota_exhausted.unwrap_or(0) > 0 || unscanned_report_count(response) > 0
}

/// `risk` values the server uses for "we could not analyze this": quota
/// exhausted / incomplete coverage (`unscanned`) or a scanner failure (`error`).
fn is_unscanned_risk(risk: &str) -> bool {
    matches!(risk, "unscanned" | "error")
}

/// The CLI's own quota notice, built from the count SUMMED across every batch.
/// The server templates its `notice` per request (25-spec batches), so echoing
/// the first batch's text next to a summed `quota_exhausted` contradicted itself.
fn quota_notice(n: u64) -> String {
    format!(
        "{n} new dependency(ies) were not scanned because your monthly scan quota is \
         exhausted — upgrade to gate them. Already-known dependencies were still checked \
         from cache."
    )
}

/// Why an explicit --lockfile / specs run ended with zero specs to send. The CLI
/// only knows about its OWN filters here: the local `.pkgradar.yml` allowlist
/// (counted) versus the lockfile parser's non-registry skips (not counted, and
/// the only other way to arrive at zero).
fn nothing_to_gate_message(allowlisted: usize) -> String {
    if allowlisted > 0 {
        format!(
            "nothing to gate — all {allowlisted} entry(ies) were allowlisted by \
             `allowlist:` in .pkgradar.yml (skipped, never scanned). If that's \
             unexpected, review the allowlist; a `waivers:` entry still scans and reports."
        )
    } else {
        "nothing to gate — every entry was filtered (git/file/workspace refs or \
         non-registry sources). Coverage is effectively zero; check the lockfile \
         path(s) above."
            .to_string()
    }
}

/// Which coverage story the renderer must tell. Pure so it is unit-testable;
/// the contradiction this fixes was "gate is GREEN but coverage is PARTIAL"
/// printed directly above "PkgRadar FAILED: N package(s) blocked" when a strict
/// workspace coverage policy blocked the unscanned specs.
#[derive(Debug, PartialEq, Eq)]
enum CoverageGap {
    None,
    /// Gate GREEN but `n` package(s) were never scanned (quota exhausted /
    /// scanner error under a fail-open coverage policy).
    PartialGreen {
        n: u64,
    },
    /// Gate RED on real findings AND `n` further package(s) went unscanned.
    PartialRed {
        n: u64,
    },
    /// Gate RED *because* `unscanned` package(s) could not be scanned (strict
    /// coverage policy). `verdict_blocks` = blocks on actual findings, if any.
    BlockedUnscanned {
        unscanned: usize,
        verdict_blocks: usize,
    },
}

fn coverage_gap(response: &GateResponse) -> CoverageGap {
    let unscanned_blocks = response
        .blocked
        .iter()
        .filter(|b| is_unscanned_risk(&b.risk))
        .count();
    let verdict_blocks = response.blocked.len() - unscanned_blocks;
    if !response.allowed && unscanned_blocks > 0 {
        return CoverageGap::BlockedUnscanned {
            unscanned: unscanned_blocks,
            verdict_blocks,
        };
    }
    if !has_coverage_gap(response) {
        return CoverageGap::None;
    }
    // Prefer the server's authoritative quota count; fall back to the number of
    // unscanned/errored reports so a pure scanner-error gap is still counted.
    let n = response
        .quota_exhausted
        .unwrap_or(0)
        .max(unscanned_report_count(response) as u64);
    if response.allowed {
        CoverageGap::PartialGreen { n }
    } else {
        CoverageGap::PartialRed { n }
    }
}

/// Render a coverage gap as `(github_annotation_for_stdout, plain_line_for_stderr)`.
/// GitHub Actions lifts `::warning::` / `::error::` lines into the run summary so
/// a partial or policy-blocked result can never hide behind the check status.
fn coverage_gap_lines(gap: &CoverageGap, fail_on: &str) -> Option<(String, String)> {
    match gap {
        CoverageGap::None => None,
        CoverageGap::PartialGreen { n } => Some((
            format!(
                "::warning::PkgRadar scanned NOTHING new for {n} package(s) (scan quota \
                 exhausted / scanner error): the gate is GREEN but coverage is PARTIAL. \
                 Upgrade your plan or wait for the quota reset to gate these."
            ),
            format!(
                "pkgradar: WARNING — {n} package(s) NOT scanned (quota exhausted / scanner \
                 error); coverage is partial. Upgrade your plan or wait for quota reset."
            ),
        )),
        CoverageGap::PartialRed { n } => Some((
            format!(
                "::warning::PkgRadar: {n} package(s) were NOT scanned (scan quota exhausted / \
                 scanner error) — coverage is PARTIAL on top of the blocking findings below. \
                 Upgrade your plan or wait for the quota reset to gate these."
            ),
            format!(
                "pkgradar: WARNING — {n} package(s) NOT scanned (quota exhausted / scanner \
                 error); coverage is partial."
            ),
        )),
        CoverageGap::BlockedUnscanned {
            unscanned,
            verdict_blocks,
        } => {
            let also = if *verdict_blocks > 0 {
                format!(
                    " {verdict_blocks} further package(s) are blocked on findings at or \
                     above `{fail_on}` — see BLOCK rows."
                )
            } else {
                String::new()
            };
            Some((
                format!(
                    "::error::PkgRadar: build FAILED because {unscanned} new dependency(ies) \
                     could not be scanned (scan quota exhausted / scanner error) under your \
                     workspace coverage policy (strict: incomplete coverage blocks). Enable \
                     'Allow checks with incomplete coverage' in \
                     https://pkgradar.com/dashboard/settings, raise your quota, or upgrade \
                     your plan to gate them.{also}"
                ),
                format!(
                    "pkgradar: FAILED — {unscanned} package(s) could not be scanned and your \
                     workspace coverage policy is strict (incomplete coverage blocks). Enable \
                     'Allow checks with incomplete coverage' in /dashboard/settings, raise your \
                     quota, or upgrade.{also}"
                ),
            ))
        }
    }
}

/// The single verdict line. Distinguishes blocks on findings from blocks on
/// unscanned specs so "FAILED: 115 blocked at or above `high`" is never printed
/// for a run whose only problem was quota.
fn verdict_line(response: &GateResponse) -> String {
    let total = response.reports.len();
    let fail_on = response.fail_on.as_str();
    let server_allowlisted = response.skipped_via_allowlist.len();
    if response.allowed {
        if total == 0 && server_allowlisted > 0 {
            return format!(
                "PkgRadar passed: nothing to scan — all {server_allowlisted} package(s) were \
                 skipped via the workspace allowlist (server-side)."
            );
        }
        return format!("PkgRadar passed: 0 packages at or above `{fail_on}` ({total} scanned).");
    }
    let unscanned = response
        .blocked
        .iter()
        .filter(|b| is_unscanned_risk(&b.risk))
        .count();
    let verdict = response.blocked.len() - unscanned;
    match (verdict, unscanned) {
        (v, 0) => format!(
            "PkgRadar FAILED: {v} package(s) blocked at or above `{fail_on}` (of {total} \
             scanned). See BLOCK rows above."
        ),
        (0, u) => format!(
            "PkgRadar FAILED: {u} package(s) blocked because they could NOT be scanned \
             (workspace coverage policy: strict) — no findings at or above `{fail_on}` among \
             the {total} checked. See the coverage error above."
        ),
        (v, u) => format!(
            "PkgRadar FAILED: {v} package(s) blocked at or above `{fail_on}` + {u} blocked as \
             unscanned (workspace coverage policy: strict) (of {total} checked). See BLOCK \
             rows above."
        ),
    }
}

/// Summary-first output: a header (counts, risk breakdown, advisories), then
/// only the rows that carry signal (blocked / review / CVE-bearing), then a
/// single unambiguous verdict line. `--verbose` adds a row for every package.
fn render_text(
    response: &GateResponse,
    waived: &[WaivedItem],
    verbose: bool,
    allowlisted: usize,
    lockfiles: usize,
    duplicates: usize,
) {
    let blocked_specs: HashSet<&str> = response.blocked.iter().map(|b| b.target.as_str()).collect();

    // --- tally ---
    let total = response.reports.len();
    let (mut high, mut review, mut low, mut other) = (0usize, 0usize, 0usize, 0usize);
    let (mut adv_pkgs, mut adv_total) = (0usize, 0usize);
    let mut eco_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for r in &response.reports {
        match r.get("risk").and_then(Value::as_str).unwrap_or("unknown") {
            "high" | "vulnerable" => high += 1,
            "review" => review += 1,
            "low" => low += 1,
            _ => other += 1,
        }
        if let Some(a) = r
            .get("advisories")
            .and_then(Value::as_array)
            .filter(|a| !a.is_empty())
        {
            adv_pkgs += 1;
            adv_total += a.len();
        }
        let eco = r.get("ecosystem").and_then(Value::as_str).unwrap_or("npm");
        *eco_counts.entry(eco).or_insert(0) += 1;
    }

    // --- summary header ---
    let eco_str = eco_counts
        .iter()
        .map(|(e, n)| format!("{n} {e}"))
        .collect::<Vec<_>>()
        .join(", ");
    let dedup_note = if duplicates > 0 {
        format!(" ({total} unique; {duplicates} deduplicated across lockfiles)")
    } else {
        String::new()
    };
    if lockfiles > 0 {
        println!(
            "PkgRadar — {total} package(s) across {lockfiles} lockfile(s): {eco_str}{dedup_note}"
        );
    } else {
        println!("PkgRadar — {total} package(s): {eco_str}{dedup_note}");
    }
    println!(
        "  risk: {high} high · {review} review · {low} low{}",
        if other > 0 {
            format!(" · {other} other")
        } else {
            String::new()
        }
    );
    if adv_total > 0 {
        println!(
            "  advisories: {adv_total} known CVE(s) on {adv_pkgs} package(s) — informational, \
             not blocking (use --fail-on-cve to gate on them)"
        );
    }
    let server_allowlisted = response.skipped_via_allowlist.len();
    if allowlisted > 0 || server_allowlisted > 0 {
        let mut via: Vec<String> = Vec::new();
        if allowlisted > 0 {
            via.push(format!("{allowlisted} via .pkgradar.yml"));
        }
        if server_allowlisted > 0 {
            via.push(format!("{server_allowlisted} via workspace allowlist"));
        }
        println!(
            "  allowlisted: {} skipped ({})",
            allowlisted + server_allowlisted,
            via.join(", ")
        );
    }
    if !waived.is_empty() {
        println!(
            "  waived: {} (reviewed — reported, not failing)",
            waived.len()
        );
    }

    // --- detail rows: blocked + review + CVE-bearing always; all if verbose ---
    for report in &response.reports {
        let target = report
            .get("target")
            .and_then(Value::as_str)
            .unwrap_or("<unknown>");
        let risk = report
            .get("risk")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let score = report.get("score").and_then(Value::as_u64).unwrap_or(0);
        let ecosystem = report
            .get("ecosystem")
            .and_then(Value::as_str)
            .unwrap_or("npm");
        let is_blocked = blocked_specs.contains(target);
        let advs = report
            .get("advisories")
            .and_then(Value::as_array)
            .filter(|a| !a.is_empty());

        // Always surface unscanned/errored rows: they're the "scanned nothing"
        // coverage gap and must never hide behind the green summary.
        let unscanned = risk == "unscanned" || risk == "error";
        let show = is_blocked || verbose || risk == "review" || advs.is_some() || unscanned;
        if show {
            let mark = if is_blocked {
                "BLOCK"
            } else if unscanned {
                "SKIP "
            } else {
                "PASS "
            };
            println!("{mark} [{ecosystem:<4}] {target:<48} risk={risk:<7} score={score}");
        }
        // Per-finding breakdown on blocked rows so a user can see WHY a package
        // was blocked (to argue the verdict or justify a waiver). Highest-
        // contribution findings first so the score reads as a sum.
        if is_blocked {
            if let Some(arr) = report.get("findings").and_then(Value::as_array) {
                let mut fs: Vec<&Value> = arr.iter().collect();
                fs.sort_by_key(|f| {
                    std::cmp::Reverse(f.get("points").and_then(Value::as_u64).unwrap_or(0))
                });
                for f in fs.iter().take(6) {
                    let kind = f.get("kind").and_then(Value::as_str).unwrap_or("?");
                    let sev = f.get("severity").and_then(Value::as_str).unwrap_or("?");
                    let pts = f.get("points").and_then(Value::as_u64).unwrap_or(0);
                    let detail = f.get("detail").and_then(Value::as_str).unwrap_or("");
                    if detail.is_empty() {
                        println!("      [{sev}] {kind} (+{pts})");
                    } else {
                        println!("      [{sev}] {kind} (+{pts}): {detail}");
                    }
                }
                if arr.len() > 6 {
                    println!("      … {} more finding(s)", arr.len() - 6);
                }
            }
        }
        if !is_blocked {
            if let Some(advs) = advs {
                let ids: Vec<&str> = advs
                    .iter()
                    .filter_map(|a| a.get("id").and_then(Value::as_str))
                    .collect();
                let shown = ids.iter().take(5).copied().collect::<Vec<_>>().join(", ");
                let extra = ids.len().saturating_sub(5);
                let suffix = if extra > 0 {
                    format!(" (+{extra} more)")
                } else {
                    String::new()
                };
                println!(
                    "      \u{26a0} {n} known CVE advisory(ies) — not blocking: {shown}{suffix}",
                    n = advs.len()
                );
            }
        }
    }

    // --- waived rows: still-scanned items that matched a waiver ---
    for w in waived {
        let mut meta = w.reason.clone();
        if let Some(r) = &w.reviewer {
            meta.push_str(&format!(" ({r}"));
            if let Some(e) = &w.expires {
                meta.push_str(&format!(", expires {e}"));
            }
            meta.push(')');
        } else if let Some(e) = &w.expires {
            meta.push_str(&format!(" (expires {e})"));
        }
        println!("WAIVE [{:<4}] {:<48} {meta}", w.eco, w.item.target);
    }

    // --- coverage gap: quota exhausted / scanner error. Branches on `allowed`:
    // a green gate that scanned nothing new gets the PARTIAL warning; a gate
    // the server BLOCKED for incomplete coverage (strict policy) gets an
    // actionable ::error:: instead — never "the gate is GREEN" above "FAILED".
    if let Some((annotation, plain)) =
        coverage_gap_lines(&coverage_gap(response), &response.fail_on)
    {
        println!("{annotation}");
        eprintln!("{plain}");
        if let Some(notice) = response.notice.as_deref() {
            if !notice.is_empty() {
                eprintln!("pkgradar: {notice}");
            }
        }
    }

    // --- verdict: one unambiguous line, on stdout so it always orders
    // after the summary/rows (mixing with stderr races under CI buffering).
    println!();
    println!("{}", verdict_line(response));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::BlockedItem;
    use crate::waiver::{days_from_civil, CompiledWaiver};
    use std::collections::HashMap;

    fn bi(target: &str) -> BlockedItem {
        BlockedItem {
            target: target.to_string(),
            risk: "high".to_string(),
            score: Some(12),
            summary: None,
        }
    }
    fn cw(pkg: &str, ver: Option<&str>, expires: Option<&str>) -> CompiledWaiver {
        CompiledWaiver::compile(&crate::config::Waiver {
            package: pkg.to_string(),
            versions: ver.map(String::from),
            reason: "reviewed".to_string(),
            reviewer: Some("a@b".to_string()),
            expires: expires.map(String::from),
        })
        .unwrap()
    }

    fn empty_response() -> GateResponse {
        GateResponse {
            allowed: true,
            fail_on: "high".to_string(),
            blocked: Vec::new(),
            reports: Vec::new(),
            quota_exhausted: None,
            notice: None,
            skipped_via_allowlist: Vec::new(),
        }
    }

    fn unscanned_block(target: &str, risk: &str) -> BlockedItem {
        BlockedItem {
            target: target.to_string(),
            risk: risk.to_string(),
            score: None,
            summary: Some("scan quota exhausted; new dependency could not be scanned".into()),
        }
    }

    #[test]
    fn quota_notice_uses_summed_count_not_first_batch() {
        // 5 batches × 23 quota-exhausted each: the server's per-batch notice
        // says "23"; ours must say 115.
        let n = quota_notice(115);
        assert!(n.starts_with("115 new dependency(ies)"), "{n}");
        assert!(!n.contains("23 "));
    }

    #[test]
    fn nothing_to_gate_names_allowlist_when_that_is_why() {
        let m = nothing_to_gate_message(4);
        assert!(m.contains("all 4 entry(ies) were allowlisted"), "{m}");
        assert!(!m.contains("git/file/workspace"), "{m}");
        let f = nothing_to_gate_message(0);
        assert!(f.contains("git/file/workspace"), "{f}");
        assert!(!f.contains("allowlisted"), "{f}");
    }

    #[test]
    fn green_gate_with_quota_gap_is_partial_green() {
        let mut r = empty_response();
        r.quota_exhausted = Some(7);
        r.reports = vec![serde_json::json!({ "target": "a@1", "risk": "unscanned" })];
        assert_eq!(coverage_gap(&r), CoverageGap::PartialGreen { n: 7 });
        let (ann, plain) = coverage_gap_lines(&coverage_gap(&r), "high").unwrap();
        assert!(ann.starts_with("::warning::"), "{ann}");
        assert!(ann.contains("gate is GREEN"), "{ann}");
        assert!(plain.contains("7 package(s) NOT scanned"), "{plain}");
        assert!(verdict_line(&r).starts_with("PkgRadar passed"));
    }

    #[test]
    fn strict_policy_block_on_unscanned_is_an_actionable_error_not_green() {
        // The contradiction: server blocked (allowed:false) purely because
        // quota-exhausted specs could not be scanned under a strict policy.
        let mut r = empty_response();
        r.allowed = false;
        r.quota_exhausted = Some(2);
        r.blocked = vec![
            unscanned_block("a@1", "unscanned"),
            unscanned_block("b@2", "error"),
        ];
        r.reports = vec![
            serde_json::json!({ "target": "a@1", "risk": "unscanned" }),
            serde_json::json!({ "target": "b@2", "risk": "error" }),
            serde_json::json!({ "target": "c@3", "risk": "low" }),
        ];
        assert_eq!(
            coverage_gap(&r),
            CoverageGap::BlockedUnscanned {
                unscanned: 2,
                verdict_blocks: 0
            }
        );
        let (ann, plain) = coverage_gap_lines(&coverage_gap(&r), "high").unwrap();
        assert!(ann.starts_with("::error::"), "{ann}");
        assert!(!ann.contains("GREEN"), "{ann}");
        assert!(
            ann.contains("build FAILED because 2 new dependency(ies) could not be scanned"),
            "{ann}"
        );
        assert!(
            ann.contains("Allow checks with incomplete coverage"),
            "{ann}"
        );
        assert!(plain.contains("coverage policy is strict"), "{plain}");
        let v = verdict_line(&r);
        assert!(
            v.contains("2 package(s) blocked because they could NOT be scanned"),
            "{v}"
        );
        assert!(!v.contains("2 package(s) blocked at or above"), "{v}");
    }

    #[test]
    fn mixed_verdict_and_unscanned_blocks_are_split_in_verdict() {
        let mut r = empty_response();
        r.allowed = false;
        r.blocked = vec![bi("evil@1.0.0"), unscanned_block("a@1", "unscanned")];
        r.reports = vec![
            serde_json::json!({ "target": "evil@1.0.0", "risk": "high" }),
            serde_json::json!({ "target": "a@1", "risk": "unscanned" }),
        ];
        assert_eq!(
            coverage_gap(&r),
            CoverageGap::BlockedUnscanned {
                unscanned: 1,
                verdict_blocks: 1
            }
        );
        let (ann, _) = coverage_gap_lines(&coverage_gap(&r), "high").unwrap();
        assert!(
            ann.contains("1 further package(s) are blocked on findings"),
            "{ann}"
        );
        let v = verdict_line(&r);
        assert!(
            v.contains("1 package(s) blocked at or above `high` + 1 blocked as unscanned"),
            "{v}"
        );
    }

    #[test]
    fn red_gate_on_findings_with_fail_open_gap_never_says_green() {
        // Blocked on a real finding; a separate quota gap exists but did NOT
        // block (fail-open policy). Warn about partial coverage, no "GREEN".
        let mut r = empty_response();
        r.allowed = false;
        r.quota_exhausted = Some(3);
        r.blocked = vec![bi("evil@1.0.0")];
        r.reports = vec![serde_json::json!({ "target": "evil@1.0.0", "risk": "high" })];
        assert_eq!(coverage_gap(&r), CoverageGap::PartialRed { n: 3 });
        let (ann, _) = coverage_gap_lines(&coverage_gap(&r), "high").unwrap();
        assert!(ann.starts_with("::warning::"), "{ann}");
        assert!(!ann.contains("GREEN"), "{ann}");
        assert!(verdict_line(&r).contains("1 package(s) blocked at or above `high` (of 1 scanned)"));
    }

    #[test]
    fn clean_gate_has_no_gap_lines() {
        let mut r = empty_response();
        r.reports = vec![serde_json::json!({ "target": "fine@3.0.0", "risk": "low" })];
        assert_eq!(coverage_gap(&r), CoverageGap::None);
        assert!(coverage_gap_lines(&coverage_gap(&r), "high").is_none());
    }

    #[test]
    fn all_server_allowlisted_reads_as_allowlisted_not_zero_scanned() {
        let mut r = empty_response();
        r.skipped_via_allowlist = vec!["a@1".into(), "b@2".into()];
        let v = verdict_line(&r);
        assert!(
            v.contains("all 2 package(s) were skipped via the workspace allowlist"),
            "{v}"
        );
        assert_eq!(
            render_json(&r, &[])["skipped_via_allowlist"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn quota_exhausted_count_triggers_coverage_gap() {
        // The P0: a GREEN gate (allowed: true) that scanned NOTHING new must
        // be flagged. quota_exhausted alone — with no reports — is enough.
        let mut r = empty_response();
        r.quota_exhausted = Some(3);
        r.notice = Some("3 new dependency(ies) were not scanned".to_string());
        assert!(has_coverage_gap(&r));
        assert_eq!(unscanned_report_count(&r), 0);

        let json = render_json(&r, &[]);
        assert_eq!(json["allowed"], true);
        assert_eq!(json["quota_exhausted"], 3);
        assert_eq!(json["notice"], "3 new dependency(ies) were not scanned");
    }

    #[test]
    fn unscanned_report_triggers_coverage_gap_and_is_counted() {
        // Even without a quota count, an `unscanned`/`error` report is a gap.
        let mut r = empty_response();
        r.reports = vec![
            serde_json::json!({ "target": "evil@1.0.0", "risk": "unscanned" }),
            serde_json::json!({ "target": "boom@2.0.0", "risk": "error" }),
            serde_json::json!({ "target": "fine@3.0.0", "risk": "low" }),
        ];
        assert!(has_coverage_gap(&r));
        assert_eq!(unscanned_report_count(&r), 2);
        assert_eq!(render_json(&r, &[])["unscanned"], 2);
    }

    #[test]
    fn clean_response_has_no_coverage_gap() {
        let mut r = empty_response();
        r.reports = vec![serde_json::json!({ "target": "fine@3.0.0", "risk": "low" })];
        assert!(!has_coverage_gap(&r));
        assert_eq!(render_json(&r, &[])["quota_exhausted"], 0);
    }

    #[test]
    fn waived_to_json_shape() {
        let w = WaivedItem {
            item: bi("sharp@0.33.5"),
            eco: "npm".to_string(),
            reason: "reviewed".to_string(),
            reviewer: Some("a@b".to_string()),
            expires: Some("2026-12-31".to_string()),
        };
        let v = waived_to_json(&w);
        assert_eq!(v["target"], "sharp@0.33.5");
        assert_eq!(v["ecosystem"], "npm");
        assert_eq!(v["reason"], "reviewed");
        assert_eq!(v["expires"], "2026-12-31");
    }

    #[test]
    fn apply_waivers_partitions_and_flags() {
        let today = days_from_civil(2026, 6, 26);
        let blocked = vec![bi("sharp@0.33.5"), bi("evil@1.0.0"), bi("stale@2.0.0")];
        let waivers = vec![
            cw("sharp", Some(">=0.33.0, <0.34.0"), Some("2026-12-31")),
            cw("stale", None, Some("2026-01-01")),
        ];
        let mut eco = HashMap::new();
        eco.insert("sharp@0.33.5".to_string(), "npm".to_string());
        let (still, waived, expired) = apply_waivers(blocked, &eco, &waivers, today);
        let still_targets: Vec<&str> = still.iter().map(|b| b.target.as_str()).collect();
        assert_eq!(still_targets, vec!["evil@1.0.0", "stale@2.0.0"]);
        assert_eq!(waived.len(), 1);
        assert_eq!(waived[0].item.target, "sharp@0.33.5");
        assert_eq!(waived[0].eco, "npm");
        assert_eq!(waived[0].reason, "reviewed");
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].target, "stale@2.0.0");
    }
}
