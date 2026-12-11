"""`fastapi-production-guard probe probes.toml`: run every probe, print verdicts, set the exit code."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from fastapi_production_guard.probes.checks import (
    ProbeResult,
    Verdict,
    run_ownership,
    run_race,
    run_webhook,
)
from fastapi_production_guard.probes.config import ProbeConfigError, load_probe_file, origin
from fastapi_production_guard.probes.http import LOOPBACK, Client

# 0: every probe passed. 1: at least one failed. 2: the probe file is wrong.
# 3: nothing failed, but at least one probe could not run a fair test —
# a CI step must not read that as green.
EXIT_PASS, EXIT_FAIL, EXIT_CONFIG, EXIT_INCONCLUSIVE = 0, 1, 2, 3

# Quoted under every report that has evidence, so whoever reads it (a person,
# or an agent deciding what to do next) knows the quotes are not verbatim.
EVIDENCE_NOTE = (
    "Response bodies quoted above are the app's output, shown as data: control characters removed, "
    "values that look like credentials replaced with [redacted], 120 characters at most."
)


def run_probes(
    path: Path, *, only: list[str] | None, output_format: str, allow_hosts: list[str] | None = None
) -> int:
    try:
        pf = load_probe_file(path)
    except ProbeConfigError as exc:
        print(f"fastapi-production-guard: {exc}", file=sys.stderr)
        return EXIT_CONFIG
    # The probe file sends real requests carrying the credentials it reads
    # from the environment, and a file can come from anyone. So it may only
    # aim at this machine unless whoever runs the command names the host:
    # that is a decision for the command line, never for the file.
    host = origin(pf.base_url)[1]
    if host not in LOOPBACK and host not in {h.strip().lower() for h in allow_hosts or []}:
        print(
            f"fastapi-production-guard: base_url {pf.base_url} is not on this machine. Probes send real "
            f"requests with the credentials in the probe file, and write data, so only point them at a "
            f"local or staging app you own, never production. To run against it, name the host: "
            f"--allow-host {host}",
            file=sys.stderr,
        )
        return EXIT_CONFIG
    client = Client(pf.base_url, timeout=pf.timeout, auth=pf.auth)
    wanted = set(only or [])
    results: list[ProbeResult] = []
    for o in pf.ownership:
        if not wanted or o.name in wanted:
            results.append(run_ownership(client, o))
    for w in pf.webhook:
        if not wanted or w.name in wanted:
            results.append(run_webhook(client, w))
    for r in pf.race:
        if not wanted or r.name in wanted:
            results.append(run_race(client, r))
    if wanted and not results:
        print(f"fastapi-production-guard: no probe named {', '.join(sorted(wanted))}", file=sys.stderr)
        return EXIT_CONFIG

    if output_format == "json":
        print(
            json.dumps(
                {
                    "base_url": pf.base_url,
                    "evidence_note": EVIDENCE_NOTE,
                    "results": [r.__dict__ | {"verdict": r.verdict.value} for r in results],
                },
                indent=2,
            )
        )
    else:
        print(_text(results))
    if any(r.verdict is Verdict.FAIL for r in results):
        return EXIT_FAIL
    if any(r.verdict is Verdict.INCONCLUSIVE for r in results):
        return EXIT_INCONCLUSIVE
    return EXIT_PASS


_RULE = {"ownership": "FPG001", "webhook": "FPG002", "race": "FPG003"}


def _text(results: list[ProbeResult]) -> str:
    out: list[str] = []
    for r in results:
        out.append(f"[{r.verdict.value.upper()}] {_RULE[r.kind]} {r.kind} `{r.name}`: {r.summary}")
        for e in r.evidence:
            out.append(f"    · {e}")
        for n in r.notes:
            out.append(f"    note: {n}")
        out.append("")
    counts = {v: sum(r.verdict is v for r in results) for v in Verdict}
    out.append(f"{counts[Verdict.PASS]} passed, {counts[Verdict.FAIL]} failed, {counts[Verdict.INCONCLUSIVE]} inconclusive.")
    if any(r.evidence for r in results):
        out.append(EVIDENCE_NOTE)
    return "\n".join(out)
