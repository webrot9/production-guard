"""Text for people, JSON for agents, SARIF for code scanning, annotations for Actions."""

from __future__ import annotations

import json
import re
import secrets
from typing import Any

from fastapi_production_guard import __version__
from fastapi_production_guard.findings import RULE_TITLES, RULES, Confidence, Finding
from fastapi_production_guard.scan import ScanResult

# The rule documents ship inside the skill, so an agent reads the same text
# offline that a person reads on GitHub.
DOCS = "https://github.com/webrot9/production-guard/blob/main/skills/fastapi-production-guard/references"


def rule_url(rule: str) -> str:
    return f"{DOCS}/{rule}.md"


# File names and suppression reasons come from the scanned repository, which
# may be someone else's pull request. Printed raw, a control character could
# rewrite the terminal, so the text report shows them as plain text.
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]+")


def _plain(text: str) -> str:
    return _CONTROL.sub(" ", text)


def _finding_dict(f: Finding) -> dict[str, Any]:
    return {
        "rule": f.rule,
        "name": f.rule_name,
        "confidence": f.confidence.value,
        "path": f.location.path,
        "line": f.location.line,
        "column": f.location.column + 1,
        "subject": f.subject,
        "message": f.message,
        "evidence": list(f.evidence),
        "fix": f.fix,
        "docs": rule_url(f.rule),
    }


def to_json(result: ScanResult, threshold: Confidence) -> str:
    unjustified = {id(f) for f in result.unjustified}
    overridden = {id(s.finding): s.reason for s in result.overridden}
    incomplete = result.incomplete()
    payload = {
        "tool": "fastapi-production-guard",
        "version": __version__,
        "root": str(result.root),
        "summary": {
            "files": result.files,
            "routes": result.routes,
            "findings": len(result.findings),
            "failing": len(result.failing(threshold)),
            "fail_on": threshold.value,
            "suppressed": len(result.suppressed),
            "parse_errors": len(result.errors),
            # False when "no findings" would not mean the code was checked;
            # `incomplete` says why. Never read an empty `findings` without it.
            "complete": not incomplete,
            "incomplete": incomplete,
        },
        "findings": [
            {
                **_finding_dict(f),
                "unjustified_suppression": id(f) in unjustified,
                "suppression_reason": overridden.get(id(f)),
            }
            for f in result.findings
        ],
        "suppressed": [{**_finding_dict(s.finding), "reason": s.reason} for s in result.suppressed],
        "parse_errors": [{"path": e.rel, "message": e.message} for e in result.errors],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def to_text(result: ScanResult, threshold: Confidence, *, color: bool) -> str:
    def c(code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if color else text

    out: list[str] = []
    unjustified = {id(f) for f in result.unjustified}
    overridden = {id(s.finding): s.reason for s in result.overridden}
    for f in result.findings:
        tag = c("1;31", f.rule) if f.confidence is Confidence.HIGH else c("1;33", f.rule)
        out.append(f"{c('1', _plain(str(f.location)))}  {tag} [{f.confidence.value}] {_plain(f.subject)}")
        out.append(f"  {_plain(f.message)}")
        for e in f.evidence:
            out.append(c("2", f"    · {_plain(e)}"))
        out.append(f"  fix: {f.fix}")
        if id(f) in unjustified:
            out.append(c("33", "  note: the `# fpg: ignore[...]` marker here has no reason, so it does not suppress"))
        if id(f) in overridden:
            out.append(c("33", f"  note: marked `# fpg: ignore` ({_plain(overridden[id(f)])}), counted because of --no-suppressions"))
        out.append(c("2", f"  docs: {rule_url(f.rule)}"))
        out.append("")
    if result.suppressed:
        # Listed, not just counted: a marker is a claim someone approved the
        # code, and the scanner cannot check who wrote it or when.
        out.append(c("2", "Suppressed by an `# fpg: ignore` marker with a reason (review new markers like code):"))
        for sup in result.suppressed:
            f = sup.finding
            out.append(c("2", f"  {_plain(str(f.location))}  {f.rule} {_plain(f.subject)}: {_plain(sup.reason)}"))
        out.append("")
    if result.errors:
        shown = result.errors[:3]
        more = len(result.errors) - len(shown)
        names = ", ".join(_plain(err.rel) for err in shown) + (f" and {more} more" if more else "")
        out.append(c("33", f"{len(result.errors)} file(s) skipped because they are not valid Python: {names}"))
    failing = len(result.failing(threshold))
    summary = (
        f"{len(result.findings)} finding(s), {failing} at or above `{threshold.value}`; "
        f"{len(result.suppressed)} suppressed with a reason; {result.files} files, {result.routes} routes."
    )
    if not result.findings:
        out.append(c("32", "No findings. ") + summary)
    else:
        out.append(summary)
    if result.files and result.routes == 0 and {"FPG001", "FPG002"} & set(result.rules):
        out.append(
            c("33", "No FastAPI routes were found under this path, so FPG001 and FPG002 had nothing to check.")
        )
    incomplete = result.incomplete()
    if incomplete:
        out.append(
            c(
                "33",
                "The scan was incomplete (" + "; ".join(incomplete) + "), so no findings here is not evidence "
                "the code is safe. `--require-complete` makes this exit 3 instead of 0.",
            )
        )
    return "\n".join(out)


def _gh_data(text: str) -> str:
    """The message of a workflow command, escaped the way the Actions runner unescapes it."""
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _gh_property(text: str) -> str:
    # A property value also ends at `,` and the message starts after `::`, so
    # a file name with either in it would otherwise set properties of its own.
    return _gh_data(text).replace(":", "%3A").replace(",", "%2C")


def to_github(result: ScanResult, threshold: Confidence) -> str:
    lines: list[str] = []
    for f in result.findings:
        level = "error" if f.confidence.rank >= threshold.rank else "warning"
        lines.append(
            f"::{level} file={_gh_property(f.location.path)},line={f.location.line},col={f.location.column + 1},"
            f"title={_gh_property(f.rule + ' ' + f.rule_name)}::{_gh_data(f.message + ' Fix: ' + f.fix)}"
        )
    for sup in result.suppressed:
        f = sup.finding
        lines.append(
            f"::notice file={_gh_property(f.location.path)},line={f.location.line},"
            f"title={_gh_property(f.rule + ' suppressed')}::"
            + _gh_data(f"{f.rule} is suppressed here by `# fpg: ignore` ({sup.reason}). Check that the marker was reviewed.")
        )
    for err in result.errors:
        lines.append(
            f"::warning file={_gh_property(err.rel)},title=Not scanned::"
            + _gh_data(f"Not valid Python, so no rule checked this file: {err.message}")
        )
    incomplete = result.incomplete()
    if incomplete:
        lines.append(
            "::warning title=Incomplete scan::"
            + _gh_data("No findings is not evidence of safety here: " + "; ".join(incomplete) + ".")
        )
    # The human-readable report quotes file names and reasons from the
    # repository. Between stop-commands markers the runner does not parse it,
    # so a line in it cannot pose as a workflow command; the token is random
    # so the text cannot end the block itself.
    token = secrets.token_hex(16)
    lines.append(f"::stop-commands::{token}")
    lines.append(to_text(result, threshold, color=False))
    lines.append(f"::{token}::")
    return "\n".join(lines)


def to_sarif(result: ScanResult, threshold: Confidence) -> str:
    rules = [
        {
            "id": rule,
            "name": name,
            "shortDescription": {"text": RULE_TITLES[rule]},
            "helpUri": rule_url(rule),
            "properties": {"tags": ["security"], "precision": "medium"},
        }
        for rule, name in RULES.items()
    ]
    results = [
        {
            "ruleId": f.rule,
            "level": "error" if f.confidence.rank >= threshold.rank else "warning",
            "message": {"text": f"{f.message}\n\nFix: {f.fix}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.location.path},
                        "region": {"startLine": f.location.line, "startColumn": f.location.column + 1},
                    }
                }
            ],
            "properties": {"confidence": f.confidence.value, "evidence": list(f.evidence)},
        }
        for f in result.findings
    ]
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "fastapi-production-guard",
                        "version": __version__,
                        "informationUri": "https://github.com/webrot9/production-guard",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)
