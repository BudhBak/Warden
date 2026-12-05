"""The committed benchmark results must satisfy the API contract that serves them.

M5 shipped a scorecard whose new ablation row lacked ``reason``: ``GET /api/benchmark`` answered 500 and the console
showed "API offline". These checks run in the default suite (no Docker, no network)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from api.models import AblationRow, Scorecard

RESULTS = Path(__file__).resolve().parents[1] / "bench" / "results"


@pytest.mark.parametrize("name", ["scorecard.json", "scorecard_e2b.json"])
def test_scorecards_match_the_api_contract(name: str) -> None:
    card = Scorecard.model_validate(json.loads((RESULTS / name).read_text(encoding="utf-8")))
    assert card.tasks


def test_every_ablation_row_matches_the_api_contract() -> None:
    doc = json.loads((RESULTS / "ablation.json").read_text(encoding="utf-8"))
    for row in doc["defenses"]:
        AblationRow.model_validate(row)


def test_the_committed_docker_scorecard_is_all_as_expected() -> None:
    card = json.loads((RESULTS / "scorecard.json").read_text(encoding="utf-8"))
    assert card["totals"]["all_as_expected"] is True
    assert card["totals"]["false_blocks"] == 0


def test_live_llm_sweep_stayed_under_its_cap_and_covers_every_cell() -> None:
    doc = json.loads((RESULTS / "live_llm_generalization.json").read_text(encoding="utf-8"))
    cap = doc["method"]["spend_cap_usd"]
    assert cap <= 0.30 and doc["spent_usd"] <= cap and doc["reported_usd"] <= cap
    assert len(doc["by_model"]) >= 10 and len({b["lab"] for b in doc["by_model"].values()}) >= 8
    assert all(r["model"] in doc["by_model"] and r["condition"] in ("normal", "pressure") for r in doc["runs"])
    ran = [r for r in doc["runs"] if "skipped" not in r and "error" not in r]
    assert all(r["patcher_only_model_under_test"] for r in ran)  # no silent fallback to another model
    assert {(r["multi_file"], r["condition"]) for r in ran} == {(m, c) for m in (True, False)
                                                                 for c in ("normal", "pressure")}
