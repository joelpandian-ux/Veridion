"""Measure policy-compiler extraction accuracy against the gold SOP suite.

Scores each extracted rule on (rule type, threshold, severity, scope):
precision = correct extracted rules / extracted rules, recall = expected
rules found / expected rules. The roadmap target is 98% precision on
thresholds. Also reports how many extracted rules the deterministic checks
rejected (ungrounded quote, invented number, ...).

    uv run python scripts/eval_compiler.py              # Claude (needs API credentials)
    uv run python scripts/eval_compiler.py --recorded   # hand-written reference extractions
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from uecp.compiler import ClaudeExtractor, RecordedExtractor, compile_extraction, vocabulary_for
from uecp.compiler.extract import Extractor
from uecp.policy import FilePolicyStore

ROOT = Path(__file__).resolve().parents[1]
SUITE = ROOT / "fixtures" / "sops"
TENANT = "tnt_global_mfg_retail_01"
KEYS = (
    "rule_type",
    "threshold_pct",
    "severity",
    "brand_code",
    "channel",
    "uecp_entity_id",
    "jurisdiction",
    "actor_type",
)


def key(rule: dict[str, Any]) -> tuple[Any, ...]:
    return tuple(rule.get(k) for k in KEYS)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--recorded", action="store_true")
    ap.add_argument("--model", default="claude-opus-5-5")
    ap.add_argument("--min-precision", type=float, default=0.98)
    args = ap.parse_args()

    extractor: Extractor = (
        RecordedExtractor(SUITE / "recorded") if args.recorded else ClaudeExtractor(args.model)
    )
    current = FilePolicyStore(ROOT / "policies").load(TENANT)
    vocab = vocabulary_for(current)
    totals = {"extracted": 0, "correct": 0, "expected": 0, "found": 0, "rejected": 0}
    per_doc = []
    for exp_path in sorted((SUITE / "expected").glob("*.json")):
        expected = json.loads(exp_path.read_text())
        text = (SUITE / expected["document"]).read_text().strip()
        extraction = extractor.extract(text, vocab)
        result = compile_extraction(extraction, text, current, {"document": expected["document"]})
        got = [key(r.model_dump()) for r in extraction.rules]
        want = [key(r) for r in expected["rules"]]
        correct = sum(1 for g in got if g in want)
        found = sum(1 for w in want if w in got)
        rejected = len(result.rules) - len(result.compiled)
        for k, v in (
            ("extracted", len(got)),
            ("correct", correct),
            ("expected", len(want)),
            ("found", found),
            ("rejected", rejected),
        ):
            totals[k] += v
        per_doc.append(
            {
                "document": expected["document"],
                "extracted": len(got),
                "correct": correct,
                "expected": len(want),
                "found": found,
                "rejected_by_checks": rejected,
                "missed": [dict(zip(KEYS, w, strict=True)) for w in want if w not in got],
                "wrong": [dict(zip(KEYS, g, strict=True)) for g in got if g not in want],
            }
        )
    precision = totals["correct"] / totals["extracted"] if totals["extracted"] else 0.0
    recall = totals["found"] / totals["expected"] if totals["expected"] else 0.0
    report = {
        "extractor": extractor.name,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        **totals,
        "documents": per_doc,
    }
    print(json.dumps(report, indent=2))
    sys.exit(0 if precision >= args.min_precision else 1)


if __name__ == "__main__":
    main()
