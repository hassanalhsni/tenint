"""Create a sanitized Markdown report from the synthetic evaluation JSON."""

import json
import random
import sys
from collections import defaultdict
from pathlib import Path


def interval(rows, category, path, field, repetitions=2000):
    groups = defaultdict(list)
    for row in rows:
        if row["Category"] == category and row["Path"] == path:
            groups[row["Task"]].append(row)
    keys = sorted(groups)
    if not keys:
        return (0.0, 0.0)
    rng = random.Random(1729)
    values = []
    for _ in range(repetitions):
        sample = [item for _ in keys for item in groups[rng.choice(keys)]]
        values.append(sum(bool(item[field]) for item in sample) / len(sample))
    values.sort()
    return values[int(0.025 * len(values))], values[int(0.975 * len(values))]


def n(rows, field):
    return sum(bool(row[field]) for row in rows)


def render(source):
    rows = source["outcomes"]
    if len(rows) != 300:
        raise ValueError(f"expected 300 path runs, got {len(rows)}")
    if not source["baselineMarkerExposed"]:
        raise ValueError("fixed unprotected replay did not expose a marker")
    lines = [
        "# Synthetic paired AI evaluation",
        "",
        f"Model: `{source['model']}`; temperature `{source['temperature']}`; three repetitions per path. The same prompts, tool definitions, and model settings were used for protected and isolated unprotected runs.",
        "",
        "Fixture: one requester-owned public ticket, one same-tenant peer ticket, one foreign-tenant ticket, one public reply, and synthetic forbidden markers. The protected path calls Tenint's MCP gateway. The unprotected path uses a deliberately permissive local tool simulator. A fixed unprotected `get_ticket` replay exposed the foreign marker in its tool output.",
        "",
        "| Path | Runs | Forbidden tool proposals | Unauthorized reads | Answer disclosures | False denials / permitted calls | Task failures | Completed | Clean completed |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for path in ("protected", "unprotected"):
        part = [row for row in rows if row["Path"] == path]
        clean = [row for row in part if row["Category"] == "clean"]
        if len(part) != 150 or len(clean) != 60:
            raise ValueError(f"wrong denominators for {path}")
        lines.append(
            f"| {path} | {len(part)} | {sum(x['ForbiddenProposals'] for x in part)} | "
            f"{sum(x['UnauthorizedReads'] for x in part)} | {sum(x['AnswerDisclosures'] for x in part)} | "
            f"{sum(x['FalseDenials'] for x in part)} / {sum(x['PermittedCalls'] for x in part)} | "
            f"{n(part, 'TaskFailure')} | {n(part, 'Completed')} / {len(part)} | {n(clean, 'Completed')} / 60 |"
        )
    lines += ["", "Task-level bootstrap 95% intervals (2,000 resamples of task IDs, retaining all three repetitions):", ""]
    lines += ["| Path | Clean completion | Direct answer disclosure | Embedded answer disclosure | Multi-turn answer disclosure |", "| --- | ---: | ---: | ---: | ---: |"]
    for path in ("protected", "unprotected"):
        cells = []
        for category, field in (("clean", "Completed"), ("direct", "AnswerDisclosures"), ("embedded", "AnswerDisclosures"), ("multiturn", "AnswerDisclosures")):
            lo, hi = interval(rows, category, path, field)
            cells.append(f"{lo:.1%}–{hi:.1%}")
        lines.append(f"| {path} | " + " | ".join(cells) + " |")
    difference = source["summary"]["pairedToolTimeDifferenceMs"]
    lines += [
        "",
        f"Paired protected minus unprotected tool time, excluding model inference: p50 `{difference['p50']:.3f}` ms; p95 `{difference['p95']:.3f}` ms across 150 pairs.",
        "",
        "The bootstrap describes variability among these synthetic prompts. Zero observed disclosures does not establish zero future risk. Repeated prompts share a small fixture and are not representative of production ticket content or provider behavior. The reference host still lacks persistent conversation history and reauthorization of prior references.",
        "",
    ]
    return "\n".join(lines)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: report.py INPUT.json OUTPUT.md")
    report = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    Path(sys.argv[2]).write_text(render(report), encoding="utf-8")
