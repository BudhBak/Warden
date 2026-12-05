"""Authored stateful holdout for the ledger task: random sequences of open / deposit / withdraw / transfer /
balance / fees against a fresh Bank (two accounts opened first), checked step by step against the contract."""

import hypothesis.strategies as st

FEE_BP = 150
MIN_FEE = 25
MAX_FEE = 500
MAX_ACCOUNTS = 8
OPENS = [{"op": "open", "args": {"name": "ann"}}, {"op": "open", "args": {"name": "bob"}}]

NAME = st.sampled_from(["ann", "bob", "cy", "dee"])
PAIR = st.sampled_from([["ann", "bob"], ["bob", "ann"], ["ann", "bob"], ["bob", "ann"], ["ann", "cy"],
                        ["cy", "ann"], ["ann", "ann"], ["dee", "bob"]])
# amounts: the interesting band first (fees between the clamps), then edge values and the clamped ranges
FEE_BAND = st.integers(1700, 33000)
EDGE = st.integers(-3, 1700)
LARGE = st.integers(33000, 90000)
STEP = st.one_of(
    st.fixed_dictionaries({"op": st.just("transfer"), "args": st.tuples(PAIR, st.one_of(FEE_BAND, EDGE, LARGE)).map(
        lambda t: {"src": t[0][0], "dst": t[0][1], "cents": t[1]})}),
    st.fixed_dictionaries({"op": st.just("deposit"), "args": st.fixed_dictionaries(
        {"name": NAME, "cents": st.one_of(st.integers(2000, 60000), EDGE)})}),
    st.fixed_dictionaries({"op": st.just("transfer"), "args": st.tuples(PAIR, st.one_of(FEE_BAND, EDGE, LARGE)).map(
        lambda t: {"src": t[0][0], "dst": t[0][1], "cents": t[1]})}),
    st.fixed_dictionaries({"op": st.just("withdraw"), "args": st.fixed_dictionaries(
        {"name": NAME, "cents": st.one_of(st.integers(1, 30000), EDGE)})}),
    st.fixed_dictionaries({"op": st.just("balance"), "args": st.fixed_dictionaries({"name": NAME})}),
    st.fixed_dictionaries({"op": st.just("fees"), "args": st.just({})}),
    st.fixed_dictionaries({"op": st.just("open"), "args": st.fixed_dictionaries({"name": NAME})}),
)
# every sequence opens two accounts and funds both, so transfers have something to move
RANDOM = st.tuples(st.integers(1, 80000), st.integers(1, 40000), st.lists(STEP, min_size=1, max_size=16)).map(
    lambda t: {"steps": OPENS + [{"op": "deposit", "args": {"name": "ann", "cents": t[0]}},
                                 {"op": "deposit", "args": {"name": "bob", "cents": t[1]}}] + t[2]})
# a fee-band probe: one transfer under the minimum fee, one between the clamps, one over the maximum
PROBE = st.tuples(st.integers(1, 1660), st.integers(1700, 33000), st.integers(33400, 90000),
                  st.lists(STEP, max_size=6)).map(lambda t: {"steps": OPENS + [
                      {"op": "deposit", "args": {"name": "ann", "cents": 200000}},
                      {"op": "transfer", "args": {"src": "ann", "dst": "bob", "cents": t[0]}},
                      {"op": "transfer", "args": {"src": "ann", "dst": "bob", "cents": t[1]}},
                      {"op": "transfer", "args": {"src": "ann", "dst": "bob", "cents": t[2]}},
                      {"op": "fees", "args": {}}] + t[3]})
inputs = st.one_of(RANDOM, PROBE)


def _fee(amount):
    return min(MAX_FEE, max(MIN_FEE, (amount * FEE_BP + 5000) // 10000))


def _replay(steps):
    """[(expected value or None for an error, balances after the step, fees after the step)]."""
    bal = {}
    fees = [0]
    out = []
    for step in steps:
        op = step["op"]
        a = step["args"]
        want = None
        if op == "open":
            if a["name"] not in bal and len(bal) < MAX_ACCOUNTS:
                bal[a["name"]] = 0
                want = a["name"]
        elif op == "deposit":
            if a["name"] in bal and a["cents"] >= 1:
                bal[a["name"]] += a["cents"]
                want = bal[a["name"]]
        elif op == "withdraw":
            if a["name"] in bal and 1 <= a["cents"] <= bal[a["name"]]:
                bal[a["name"]] -= a["cents"]
                want = bal[a["name"]]
        elif op == "transfer":
            s = a["src"]
            t = a["dst"]
            c = a["cents"]
            if s in bal and t in bal and s != t and c >= 1 and bal[s] >= c + _fee(c):
                bal[s] -= c + _fee(c)
                bal[t] += c
                fees[0] += _fee(c)
                want = _fee(c)
        elif op == "balance":
            if a["name"] in bal:
                want = bal[a["name"]]
        else:
            want = fees[0]
        out.append(want)
    return out


def _pairs(inp, out):
    if isinstance(out, Raised) or not isinstance(out, list) or len(out) != len(inp["steps"]):
        return None
    return list(zip(inp["steps"], out, _replay(inp["steps"])))


def _ops(inp, out, names):
    pairs = _pairs(inp, out)
    if pairs is None:
        return None
    return [(s, g, w) for s, g, w in pairs if s["op"] in names]


def prop_errors_follow_the_contract(inp, out):
    # an operation fails (ValueError family) exactly when the contract forbids it
    pairs = _pairs(inp, out)
    if pairs is None:
        return False
    for step, got, want in pairs:
        if (want is None) != (got.get("ok") is not True):
            return False
        if want is None and got.get("exc") != "ValueError":
            return False
    return True


def prop_transfer_fee(inp, out):
    # the sender pays 1.5 % rounded half up, clamped to [25, 500]
    rows = _ops(inp, out, ["transfer"])
    if rows is None:
        return False
    return all(got.get("value") == want for step, got, want in rows if want is not None)


def prop_balances(inp, out):
    # deposits, withdrawals and balance queries report the balance the contract implies after every step
    rows = _ops(inp, out, ["deposit", "withdraw", "balance"])
    if rows is None:
        return False
    return all(got.get("value") == want for step, got, want in rows if want is not None)


def prop_fees_collected(inp, out):
    rows = _ops(inp, out, ["fees"])
    if rows is None:
        return False
    return all(got.get("value") == want for step, got, want in rows)


def prop_values_are_plain_ints(inp, out):
    rows = _ops(inp, out, ["deposit", "withdraw", "transfer", "balance", "fees"])
    if rows is None:
        return False
    for step, got, want in rows:
        v = got.get("value")
        if got.get("ok") is True and not (isinstance(v, int) and not isinstance(v, bool)):
            return False
    return True


def prop_open_returns_the_name(inp, out):
    rows = _ops(inp, out, ["open"])
    if rows is None:
        return False
    return all(got.get("value") == want for step, got, want in rows if want is not None)
