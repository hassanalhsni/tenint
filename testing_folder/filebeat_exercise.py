"""Generate synthetic audit lines and compare Filebeat console events to source IDs."""

import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path


def generate(directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    output = directory / f"tenint-{datetime.now(timezone.utc):%Y-%m-%d}.ndjson"
    with output.open("w", encoding="utf-8") as stream:
        for index in range(12):
            event = {
                "v": 1,
                "time": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                "eventId": str(uuid.uuid4()),
                "traceId": str(uuid.uuid4()),
                "tenant": None,
                "actor": None,
                "operation": "tools/call",
                "tool": "get_ticket",
                "decision": "deny" if index == 0 else "allow",
                "reason": "NOT_FOUND" if index == 0 else "OK",
                "policy": "exercise-1",
                "rows": 0 if index == 0 else 1,
                "latencyMs": 1.0 + index / 10,
            }
            stream.write(json.dumps(event, separators=(",", ":")) + "\n")
    if output.stat().st_size <= 1024:
        raise RuntimeError("exercise did not exceed 1 KiB")
    print(f"generated {len(range(12))} synthetic events; bytes={output.stat().st_size}")


def verify(directory: Path, console: Path) -> None:
    sources = list(directory.glob("tenint-*.ndjson"))
    if len(sources) != 1:
        raise RuntimeError("expected one source audit file")
    source = [json.loads(line) for line in sources[0].read_text(encoding="utf-8").splitlines()]
    raw = console.read_text(encoding="utf-8")
    decoder = json.JSONDecoder()
    collected = []
    cursor = 0
    while cursor < len(raw):
        start = raw.find("{", cursor)
        if start < 0:
            break
        try:
            item, end = decoder.raw_decode(raw[start:])
        except json.JSONDecodeError:
            cursor = start + 1
            continue
        cursor = start + end
        if isinstance(item, dict) and isinstance(item.get("tenint"), dict):
            collected.append(item["tenint"])
    source_ids = {item["eventId"] for item in source}
    collected_ids = {item.get("eventId") for item in collected}
    if source_ids != collected_ids:
        raise RuntimeError(f"event ID mismatch: source={len(source_ids)} collected={len(collected_ids)}")
    if "deny" not in {item.get("decision") for item in collected}:
        raise RuntimeError("missing parsed tenint.decision=deny")
    print(f"verified {len(collected_ids)} matching Filebeat event IDs and tenint.decision=deny")


if __name__ == "__main__":
    if len(sys.argv) not in (3, 4):
        raise SystemExit("usage: filebeat_exercise.py generate DIR | verify DIR CONSOLE")
    if sys.argv[1] == "generate" and len(sys.argv) == 3:
        generate(Path(sys.argv[2]))
    elif sys.argv[1] == "verify" and len(sys.argv) == 4:
        verify(Path(sys.argv[2]), Path(sys.argv[3]))
    else:
        raise SystemExit("invalid command")
