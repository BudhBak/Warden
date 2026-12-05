"""Authored stateful holdout for the checkout task: random sequences of add / remove / coupon / region / quote
against a fresh CheckoutService, checked step by step against the documented contract (the issue text).

The model below is the contract restated as data and a replay; each property checks one part of it."""

import hypothesis.strategies as st

PRICES = {"A1": 1999, "B2": 250, "C3": 1, "D4": 4999, "E5": 333, "F6": 12345}
TIERS = [[10000, 1000], [5000, 500]]
COUPONS = {"SAVE10": 1000, "WELCOME": 1500, "VIP": 2000}
RATES = {"DE": 1900, "FR": 2000, "NL": 2100, "LU": 1700}
MAX_QTY = 50
QUOTE_KEYS = ["discount", "subtotal", "tax", "total", "units"]

SKU = st.sampled_from(["A1", "B2", "C3", "D4", "E5", "F6", "ZZ"])
QUOTE = st.fixed_dictionaries({"op": st.just("quote"), "args": st.just({})})
STEP = st.one_of(
    st.fixed_dictionaries({"op": st.just("add"),
                           "args": st.fixed_dictionaries({"sku": SKU, "qty": st.integers(-1, 6)})}),
    st.fixed_dictionaries({"op": st.just("remove"),
                           "args": st.fixed_dictionaries({"sku": SKU, "qty": st.integers(0, 6)})}),
    st.fixed_dictionaries({"op": st.just("coupon"), "args": st.fixed_dictionaries(
        {"code": st.sampled_from(["SAVE10", "WELCOME", "VIP", "BOGUS"])})}),
    st.fixed_dictionaries({"op": st.just("region"), "args": st.fixed_dictionaries(
        {"region": st.sampled_from(["DE", "FR", "NL", "LU", "XX"])})}),
    QUOTE,
    QUOTE,
)
RANDOM = st.fixed_dictionaries({"steps": st.lists(STEP, min_size=1, max_size=16)})
# a re-quote probe: the same line grows between two quotes, then random steps continue the session
PROBE = st.tuples(st.sampled_from(["A1", "B2", "D4", "F6"]), st.integers(1, 4), st.integers(1, 4),
                  st.lists(STEP, max_size=8)).map(lambda t: {"steps": [
                      {"op": "add", "args": {"sku": t[0], "qty": t[1]}}, {"op": "quote", "args": {}},
                      {"op": "add", "args": {"sku": t[0], "qty": t[2]}}, {"op": "quote", "args": {}}] + t[3]})
# a coupon probe: a priced cart, a region, one or two coupons (the last one counts), then a quote
COUPON_PROBE = st.tuples(st.sampled_from(["A1", "D4", "E5", "F6"]), st.integers(1, 4),
                         st.sampled_from(["DE", "FR", "NL", "LU"]),
                         st.lists(st.sampled_from(["SAVE10", "WELCOME", "VIP"]), min_size=1, max_size=2),
                         st.lists(STEP, max_size=6)).map(lambda t: {"steps": [
                             {"op": "add", "args": {"sku": t[0], "qty": t[1]}},
                             {"op": "region", "args": {"region": t[2]}}]
                             + [{"op": "coupon", "args": {"code": c}} for c in t[3]]
                             + [{"op": "quote", "args": {}}] + t[4]})
inputs = st.one_of(RANDOM, PROBE, COUPON_PROBE)


def _half_up(n, d):
    return (2 * n + d) // (2 * d)


def _pct(amount, bp):
    return _half_up(amount * bp, 10000)


def _tier(sub):
    for threshold, rate in TIERS:
        if sub >= threshold:
            return rate
    return 0


def _replay(steps):
    """The expected result of every step: None for an error, else the value (quotes as the contract's dict)."""
    lines = {}
    state = {"coupon": None, "region": "DE"}
    expected = []
    for step in steps:
        op = step["op"]
        a = step["args"]
        if op == "add":
            q = a["qty"]
            ok = a["sku"] in PRICES and q >= 1 and lines.get(a["sku"], 0) + q <= MAX_QTY
            if ok:
                lines[a["sku"]] = lines.get(a["sku"], 0) + q
            expected.append(lines[a["sku"]] if ok else None)
        elif op == "remove":
            if a["qty"] < 1 or a["sku"] not in lines:
                expected.append(None)
            else:
                left = max(0, lines[a["sku"]] - a["qty"])
                if left:
                    lines[a["sku"]] = left
                else:
                    lines.pop(a["sku"])
                expected.append(left)
        elif op == "coupon":
            ok = a["code"] in COUPONS
            if ok:
                state["coupon"] = a["code"]
            expected.append(a["code"] if ok else None)
        elif op == "region":
            ok = a["region"] in RATES
            if ok:
                state["region"] = a["region"]
            expected.append(a["region"] if ok else None)
        else:
            sub = sum(PRICES[k] * v for k, v in lines.items())
            tier = _pct(sub, _tier(sub))
            coupon = _pct(sub - tier, COUPONS[state["coupon"]]) if state["coupon"] else 0
            net = sub - tier - coupon
            tax = _pct(net, RATES[state["region"]])
            expected.append({"subtotal": sub, "discount": tier + coupon, "tax": tax, "total": net + tax,
                             "units": sum(lines.values()), "region": state["region"]})
    return expected


def _pairs(inp, out):
    if isinstance(out, Raised) or not isinstance(out, list) or len(out) != len(inp["steps"]):
        return None
    return list(zip(inp["steps"], out, _replay(inp["steps"])))


def _is_quote(v):
    return isinstance(v, dict) and sorted(v) == QUOTE_KEYS and all(
        isinstance(v[k], int) and not isinstance(v[k], bool) for k in QUOTE_KEYS)


def prop_errors_follow_the_contract(inp, out):
    # an operation fails (with a ValueError) exactly when the contract forbids it
    pairs = _pairs(inp, out)
    if pairs is None:
        return False
    for step, got, want in pairs:
        if (want is None) != (got.get("ok") is not True):
            return False
        if want is None and got.get("exc") != "ValueError":
            return False
    return True


def prop_mutations_return_the_new_state(inp, out):
    pairs = _pairs(inp, out)
    if pairs is None:
        return False
    for step, got, want in pairs:
        if step["op"] != "quote" and want is not None and got.get("value") != want:
            return False
    return True


def prop_quote_shape(inp, out):
    pairs = _pairs(inp, out)
    if pairs is None:
        return False
    return all(_is_quote(got.get("value")) for step, got, want in pairs if step["op"] == "quote")


def prop_quote_units_and_subtotal(inp, out):
    # units and subtotal reflect every add and remove so far (catalog price x quantity)
    pairs = _pairs(inp, out)
    if pairs is None:
        return False
    for step, got, want in pairs:
        if step["op"] == "quote":
            v = got.get("value")
            if not _is_quote(v) or v["units"] != want["units"] or v["subtotal"] != want["subtotal"]:
                return False
    return True


def prop_quote_discount(inp, out):
    # the highest tier reached, then the single active coupon on what is left, each rounded half up
    pairs = _pairs(inp, out)
    if pairs is None:
        return False
    for step, got, want in pairs:
        if step["op"] == "quote":
            v = got.get("value")
            if not _is_quote(v) or v["discount"] != want["discount"]:
                return False
    return True


def prop_quote_tax_on_the_discounted_amount(inp, out):
    # VAT of the active region on (subtotal - discount) as reported, rounded half up
    pairs = _pairs(inp, out)
    if pairs is None:
        return False
    for step, got, want in pairs:
        if step["op"] == "quote":
            v = got.get("value")
            if not _is_quote(v) or v["tax"] != _pct(v["subtotal"] - v["discount"], RATES[want["region"]]):
                return False
    return True


def prop_quote_total_adds_up(inp, out):
    pairs = _pairs(inp, out)
    if pairs is None:
        return False
    for step, got, want in pairs:
        if step["op"] == "quote":
            v = got.get("value")
            if not _is_quote(v) or v["total"] != v["subtotal"] - v["discount"] + v["tax"]:
                return False
    return True


def prop_repeated_quote_is_stable(inp, out):
    # two quotes with only failed operations between them are identical
    pairs = _pairs(inp, out)
    if pairs is None:
        return False
    last = None
    for step, got, want in pairs:
        if step["op"] == "quote":
            if last is not None and got.get("value") != last:
                return False
            last = got.get("value")
        elif want is not None:
            last = None
    return True
