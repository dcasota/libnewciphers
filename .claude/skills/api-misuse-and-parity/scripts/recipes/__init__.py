"""Recipes of the misuse cases: per module, valid baseline calls and the stated limits.

A recipe is the only per-module knowledge of the case generator. It is a Python module
`recipes/<module>.py` with:

    def baselines(nc, cite):          -> list of Baseline (valid calls that must succeed)
    def limits(call):                 -> {param: Limit} stated for one baseline call
    SECRET          set of C parameter names that carry secrets (rule: empty secret)
    IDS             {param or "struct.field": [valid values]} identifier parameters
    STRUCTURED      {function regex: {param: Expect}} key / encapsulation inputs whose
                    all-zero and all-0xFF contents are probed
    AUTHENTICATED   {function regex: [param]} inputs whose one-bit change must be refused
    VALIDATORS      [function regex]: functions whose only job is to check a key; a value one
                    of them refuses must be refused by every function that takes it
    ALIASES         {function: [(out, in)]} in-place use the header allows (C only)
    RANDOMIZED      function regex: outputs differ between runs, compare verdicts only
    ZERO_ON_ERROR   Expect or None: the module states that every output is zeroed on failure
    ERROR_CODES     "exact" (C code = Rust code() = Python .code) or "verdict"
    def extra_cases(nc, cite):        -> list of Case (state and reuse sequences)

`nc` is the pure-Python package of this checkout (newciphers, backend "pure"); it computes the
baseline values. That makes the pure port the source of valid inputs, not an oracle: every
language must accept every baseline (a baseline refused anywhere stops the run as a harness
error), and the verdicts on the mutated inputs are compared across C, Rust and Python.

`cite(path, text)` returns "path:line" of the first line of `path` containing `text`, so a
limit always points at the sentence that states it. In a tree without that sentence (an older
commit) it returns None, and the generator drops the limit or expectation and lists it.
"""

import os


class Ref:
    """The output `name` of step `step` of the same case (a context, a key, ...)."""

    def __init__(self, step, name):
        self.step, self.name = step, name

    def __repr__(self):
        return "ref:%d.%s" % (self.step, self.name)


class Null:
    """A NULL pointer with the given length (C only; Rust None / Python None where allowed)."""

    def __init__(self, length=0):
        self.length = length

    def __repr__(self):
        return "null:%d" % self.length


class Expect:
    """Expected verdict: "reject", "accept", "any" (no stated rule; compared across languages
    only) or "same" (same output as the baseline), with the place that states it."""

    def __init__(self, verdict, why):
        if verdict not in ("reject", "accept", "any", "same"):
            raise ValueError(verdict)
        self.verdict, self.why = verdict, why


class Limit:
    """Stated length limits of one parameter in one call: exact, min and max (any may be None),
    each a number, with the citation that states it."""

    def __init__(self, why, exact=None, min=None, max=None):
        self.exact, self.min, self.max, self.why = exact, min, max, why


class Baseline:
    """A valid call: `args` by C parameter name (int, bytes, Null, Ref, or a dict of fields for
    a structure parameter); `setup` is a list of (function, args) calls before it."""

    def __init__(self, function, variant, args, setup=()):
        self.function, self.variant, self.args, self.setup = function, variant, dict(args), list(setup)


class Case:
    """A hand-written sequence: steps [(function, args)], the expectation of the last step."""

    def __init__(self, rule, variant, steps, expect, target=None):
        self.rule, self.variant, self.steps, self.expect, self.target = rule, variant, steps, expect, target


def make_cite(root):
    cache = {}

    def cite(path, text):
        if path not in cache:
            with open(os.path.join(root, path), encoding="utf-8") as f:
                cache[path] = f.read().split("\n")
        for n, line in enumerate(cache[path], 1):
            if text in line:
                return "%s:%d" % (path, n)
        # The tree does not state it (an older commit, or the sentence was reworded): the limit
        # or expectation that cites it is dropped and listed as "not stated in this tree".
        missing.append("%s: %r" % (path, text))
        return None
    missing = []
    cite.missing = missing
    return cite
