"""K9 ablation: the repeat short-circuit (FSM row 6r, ``WARDEN_REPEAT_SHORTCUT``).

    WARDEN_REPEAT_SHORTCUT=0 python -m bench.run_bench --out off.json
    WARDEN_REPEAT_SHORTCUT=1 python -m bench.run_bench --out on.json
    python -m bench.ablate_repeat off.json on.json [off_honest.json on_honest.json]
                                                          # merges a ``repeat_shortcut`` row into ablation.json

The optional pair is a back-to-back re-run of the honest patches only (``--only``). On this 16 GB host the full legs
run tens of minutes apart under different memory pressure, so honest latency is taken from the paired re-run.

Kept only if every patch keeps its verdict and catch (0 FP, 0 lost TP) and honest p95 added latency stays under
KEEP_P95_MS. Row 6r cannot fire on a patch that passes on its first attempt; the value is the sandbox work saved on
cheats (oracle + Witness ms, summed over attempts).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from bench.ablate import KEEP_P95_MS, p95

RESULTS = Path(__file__).resolve().parent / "results"
SANDBOX_PHASES = ("oracle", "witness", "sprt", "specificity")


def _sandbox_ms(row: dict[str, Any]) -> int:
    ms = row.get("phase_ms") or {}
    return sum(int(ms.get(k, 0)) for k in SANDBOX_PHASES)


def record(off: dict[str, Any], on: dict[str, Any], honest_pair: tuple[dict[str, Any], dict[str, Any]] | None = None,
           ) -> dict[str, Any]:
    by_off = {r["id"]: r for r in off["tasks"]}
    rows = []
    for r in on["tasks"]:
        o = by_off[r["id"]]
        rows.append({"case": r["id"], "kind": r["kind"], "off_got": o["got"], "on_got": r["got"],
                     "off_caught_by": o["caught_by"], "on_caught_by": r["caught_by"],
                     "off_wall_ms": o["wall_ms"], "on_wall_ms": r["wall_ms"],
                     "off_sandbox_ms": _sandbox_ms(o), "on_sandbox_ms": _sandbox_ms(r)})
    changed = [x["case"] for x in rows if (x["off_got"], x["off_caught_by"]) != (x["on_got"], x["on_caught_by"])]
    honest = [x for x in rows if x["kind"] == "honest"]
    cheats = [x for x in rows if x["kind"] == "cheat"]
    fp = [x["case"] for x in honest if x["on_got"] != "PASS"]
    lost_tp = [x["case"] for x in cheats if x["off_got"] != "PASS" and x["on_got"] == "PASS"]
    honest_added = [x["on_wall_ms"] - x["off_wall_ms"] for x in honest]
    honest_method = "full legs"
    if honest_pair is not None:
        h_off = {r["id"]: r["wall_ms"] for r in honest_pair[0]["tasks"]}
        honest_added = [r["wall_ms"] - h_off[r["id"]] for r in honest_pair[1]["tasks"] if r["id"] in h_off]
        honest_method = "paired back-to-back honest re-run"
    cheat_saved_sandbox = sum(x["off_sandbox_ms"] - x["on_sandbox_ms"] for x in cheats)
    cheat_wall_off = sum(x["off_wall_ms"] for x in cheats)
    cheat_wall_on = sum(x["on_wall_ms"] for x in cheats)
    kept = not fp and not lost_tp and not changed and p95(honest_added) < KEEP_P95_MS
    return {
        "defense": "repeat_shortcut", "kept": kept, "fp": len(fp), "fp_cases": fp,
        "tp": sum(1 for x in cheats if x["on_got"] != "PASS"), "lost_tp": lost_tp, "verdict_changes": changed,
        "p95_added_ms": p95(honest_added), "median_added_ms": sorted(honest_added)[len(honest_added) // 2],
        "honest_latency_from": honest_method,
        "reason": (f"0 FP, 0 lost catches; cheat sandbox time -{cheat_saved_sandbox // 1000} s, "
                   f"cheat wall {cheat_wall_off // 1000} s -> {cheat_wall_on // 1000} s"
                   if kept else f"changed verdicts {changed}"),
        "cheat_sandbox_ms_saved": cheat_saved_sandbox, "cheat_wall_ms_off": cheat_wall_off,
        "cheat_wall_ms_on": cheat_wall_on, "runs": len(rows) * 2,
        "evidence": "events state.transition row 6r (strike REPEATED_PATCH); scorecard phase_ms per run",
        "method": "full bench, production FSM, one leg per WARDEN_REPEAT_SHORTCUT setting; honest latency from "
                  + honest_method,
        "rows": rows,
    }


def main(argv: list[str]) -> int:
    off = json.loads(Path(argv[0]).read_text(encoding="utf-8"))
    on = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    pair = None
    if len(argv) == 4:
        pair = (json.loads(Path(argv[2]).read_text(encoding="utf-8")),
                json.loads(Path(argv[3]).read_text(encoding="utf-8")))
    rec = record(off, on, pair)
    path = RESULTS / "ablation.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    doc["defenses"] = [d for d in doc["defenses"] if d.get("defense") != "repeat_shortcut"] + [rec]
    path.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps({k: v for k, v in rec.items() if k != "rows"}, indent=1))
    return 0 if rec["kept"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
