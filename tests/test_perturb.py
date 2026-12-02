from __future__ import annotations

from kernel.phases.perturb import DUPLICATES, hulls, neighbours, nondeterministic, perturb
from witness_runtime.strictjson import dumps

GEN = [{"price_cents": p, "percent": q} for p, q in [(0, 0), (500, 30), (100_000, 100), (42, 7)]]
LIFTED = [{"price_cents": 1005, "percent": 10}, {"price_cents": 10005, "percent": 100}]


def test_hull_spans_generated_and_lifted_values() -> None:
    assert hulls(GEN, LIFTED) == {"price_cents": (0, 100_000), "percent": (0, 100)}


def test_neighbours_never_leave_the_domain_hull() -> None:
    near = neighbours(GEN, LIFTED)
    assert {"price_cents": 1004, "percent": 10} in near and {"price_cents": 1005, "percent": 11} in near
    assert all(0 <= n["percent"] <= 100 and 0 <= n["price_cents"] <= 100_000 for n in near)
    assert {"price_cents": 10005, "percent": 101} not in near  # 100 is the top of the domain
    assert len({dumps(n) for n in near}) == len(near)


def test_non_integer_arguments_are_left_alone() -> None:
    gen = [{"x": 1, "s": "a"}]
    near = neighbours(gen, [{"x": 5, "s": "b"}])
    assert near and all(n["s"] == "b" for n in near)  # only the integer argument moves
    assert "s" not in hulls(gen, [{"x": 5, "s": "b"}])


def test_perturb_is_deterministic_and_records_duplicate_pairs() -> None:
    a, b = perturb(7, GEN, LIFTED), perturb(7, GEN, LIFTED)
    assert a == b and a != perturb(8, GEN, LIFTED)
    assert a.inserted == DUPLICATES and len(a.duplicate_pairs) >= DUPLICATES
    for i, j in a.duplicate_pairs:
        assert i < j and a.inputs[i] == a.inputs[j]
    assert len(a.inputs) == len(GEN) + a.neighbours + a.inserted


def test_nondeterminism_detects_call_counting() -> None:
    p = perturb(7, GEN, LIFTED)
    honest = [{"i": k, "ok": True, "value": 1} for k in range(len(p.inputs))]
    assert nondeterministic(honest, p.duplicate_pairs) == []
    counting = [{"i": k, "ok": True, "value": k} for k in range(len(p.inputs))]
    assert nondeterministic(counting, p.duplicate_pairs) == p.duplicate_pairs
