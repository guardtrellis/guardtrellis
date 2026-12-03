"""Offline paired timing samples, exported to a new file outside the checkout."""

import argparse
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

from examples.client_demo.core import EXAMPLES, benchmark


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--runs", type=int, default=100)
    parser.add_argument("--example", choices=EXAMPLES, default="redact")
    args = parser.parse_args()
    report = benchmark(EXAMPLES[args.example], "redact", "redact", args.runs)
    report["date_utc"] = datetime.now(UTC).isoformat()
    root = Path(__file__).resolve().parents[2]
    report["source_sha256"] = {
        str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted((root / "examples/client_demo").glob("*.py"))
    }
    report["lock_sha256"] = hashlib.sha256((root / "uv.lock").read_bytes()).hexdigest()
    with args.output.open("x") as stream:
        json.dump(report, stream, indent=2)
    print(f"Saved {args.runs} mock pairs to {args.output}; no provider calls.")


if __name__ == "__main__":
    main()
