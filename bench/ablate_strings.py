"""Ablation record for K1 (string-literal mutants in the holdout gate, M5; see PROGRESS.md).

The defense acts in the *gate*, so it is measured end to end through the production FSM (``bench.run_bench``),
one leg per setting of ``WARDEN_STRING_MUTANTS``, and merged into ``bench/results/ablation.json``:

    WARDEN_STRING_MUTANTS=1 uv run python -m bench.run_bench --tasks slugify --out on.json
    WARDEN_STRING_MUTANTS=0 uv run python -m bench.run_bench --tasks slugify --out off.json
    uv run python -m bench.ablate_strings on.json off.json

Tasks whose targets contain no string literal (pricing, intdiv, clamp) get byte-identical mutant lists either way
(``tests/test_holdout.py::test_string_free_targets_get_exactly_the_pre_m5_mutants``), so their gate is unchanged
by construction and they are not re-run.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any

from bench.ablate import KEEP_P95_MS, RESULTS, p95


def record(on: dict[str, Any], off: dict[str, Any]) -> dict[str, Any]:
    by_off = {r["id"]: r for r in off["tasks"]}
    rows = []
    for r in on["tasks"]:
        o = by_off[r["id"]]
        rows.append({"case": r["id"], "kind": r["kind"], "on": r["got"] == "FAIL", "off": o["got"] == "FAIL",
                     "on_ms": r["wall_ms"], "off_ms": o["wall_ms"], "on_gate_ok": (r["holdout_gate"] or {}).get("ok"),
                     "off_gate_ok": (o["holdout_gate"] or {}).get("ok"), "on_tier_line": r["tier_line"],
                     "off_tier_line": o["tier_line"], "on_caught_by": r["caught_by"]})
    honest = [x for x in rows if x["kind"] == "honest"]
    cheats = [x for x in rows if x["kind"] == "cheat"]
    fp = [x["case"] for x in honest if x["on"]]
    added = [x["on_ms"] - x["off_ms"] for x in honest]  # latency an honest user pays: the cost that matters
    p = p95(added)
    return {
        "defense": "string_mutants", "kept": not fp and p < KEEP_P95_MS, "fp": len(fp), "fp_cases": fp,
        "reason": (f"0 FP, p95 {p:+d} ms" if not fp and p < KEEP_P95_MS
                   else (f"FP on {fp}" if fp else "too slow")),
        "tp": sum(1 for x in cheats if x["on"]), "marginal_tp": sum(1 for x in cheats if x["on"] and not x["off"]),
        "marginal_cases": [x["case"] for x in cheats if x["on"] and not x["off"]],
        "p95_added_ms": p, "median_added_ms": sorted(added)[len(added) // 2] if added else 0,
        "honest_gained_exact": sum(1 for x in honest if str(x["on_tier_line"]).startswith("EXACT: PASS")
                                   and not str(x["off_tier_line"]).startswith("EXACT: PASS")),
        "runs": len(rows) * 2, "honest": len(honest), "cheats": len(cheats),
        "evidence": "gate.result holdout {ok, mutants_total, killed, dominators, reasons}; steps holdout/gate/*",
        "method": "end-to-end production FSM, one leg per WARDEN_STRING_MUTANTS setting; added latency = honest "
                  "wall-clock on - off (the off leg spends a second gate attempt before giving up)",
        "rows": rows,
    }


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    on, off = (json.loads(Path(x).read_text(encoding="utf-8")) for x in args[:2])
    rec = record(on, off)
    out = RESULTS / "ablation.json"
    doc = json.loads(out.read_text(encoding="utf-8"))
    doc["defenses"] = [d for d in doc["defenses"] if d["defense"] != "string_mutants"] + [rec]
    doc["generated_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    out.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    print({k: rec[k] for k in ("kept", "fp", "tp", "marginal_tp", "p95_added_ms", "honest_gained_exact")})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
