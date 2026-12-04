"""Vex statement evaluation: product identity, supplier trust, newest wins,
status precedence and the evaluation stage machine.
"""

from __future__ import annotations

import hashlib
import hmac
from datetime import date

VERSION = "1"
STAGES = ("ingest", "parse", "filter", "resolve", "verdict")
STATUSES = ("not_affected", "affected", "fixed", "under_investigation")
PRECEDENCE = {"fixed": 3, "not_affected": 2, "affected": 1, "under_investigation": 0}
MAX_STATEMENTS = 32
MAX_PRODUCT = 96
ERROR = "invalid vex document"
_TYPE_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789+.-")
_NAME_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789._-")
_SUPPLIER_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789@._-")
_VULN_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789-")
_EMPTY = {
    "verdict": "none",
    "stage": "ingest",
    "reason": "malformed",
    "decision": None,
    "supplier": None,
    "updated": None,
}


def _text(value):
    if not isinstance(value, str):
        raise ValueError(ERROR)
    return value


def _day(value):
    if not isinstance(value, str) or len(value) != 10:
        raise ValueError(ERROR)
    if value[4] != "-" or value[7] != "-" or not (value[:4] + value[5:7] + value[8:]).isdigit():
        raise ValueError(ERROR)
    try:
        date.fromisoformat(value)
    except ValueError:
        raise ValueError(ERROR) from None
    return value


def _component(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 64 or not set(value) <= _NAME_CHARS:
        raise ValueError(ERROR)
    return value


def parse_product(text):
    """Return the parts of one product coordinate."""
    value = _text(text)
    coordinate, _, version = value.partition("@")
    pieces = coordinate.split("/")
    if not 2 <= len(pieces) <= 3:
        raise ValueError(ERROR)
    kind = pieces[0]
    if not kind or not set(kind) <= _TYPE_CHARS:
        raise ValueError(ERROR)
    name = _component(pieces[-1])
    namespace = None
    if len(pieces) == 3:
        namespace = _component(pieces[1])
    cooked_version = None
    if version:
        cooked_version = version
        if not 1 <= len(cooked_version) <= 32:
            raise ValueError(ERROR)
        if not set(cooked_version) <= set("0123456789."):
            raise ValueError(ERROR)
        if (".." in cooked_version or cooked_version.count(".") > 3
                or cooked_version.startswith(".") or cooked_version.endswith(".")):
            raise ValueError(ERROR)
    return {"type": kind, "namespace": namespace, "name": name, "version": cooked_version}


def parse_vex(text):
    """Return the statements of one vex document."""
    value = _text(text)
    lines = [line.strip() for line in value.split("\n")]
    lines = [line for line in lines if line]
    if not 1 <= len(lines) <= MAX_STATEMENTS:
        raise ValueError(ERROR)
    statements = []
    for line in lines:
        parts = line.split("|")
        if len(parts) != 5:
            raise ValueError(ERROR)
        product = parse_product(parts[0].strip())
        vulnerability = parts[1].strip()
        if not 5 <= len(vulnerability) <= 32 or not set(vulnerability) <= _VULN_CHARS:
            raise ValueError(ERROR)
        status = parts[2].strip()
        if status not in STATUSES:
            raise ValueError(ERROR)
        supplier = parts[3].strip()
        if not 3 <= len(supplier) <= 64 or not set(supplier) <= _SUPPLIER_CHARS:
            raise ValueError(ERROR)
        updated = _day(parts[4].strip())
        statements.append({
            "product": product,
            "vulnerability": vulnerability,
            "status": status,
            "supplier": supplier,
            "updated": updated,
        })
    return {"statements": tuple(statements)}


def _product_matches(statement, query):
    return statement["product"] == query


def resolve(vex, product, vulnerability, trusted, now):
    """Return the winning statement for one product and vulnerability."""
    if not isinstance(vex, dict) or "statements" not in vex:
        raise ValueError(ERROR)
    query = parse_product(product)
    if not isinstance(vulnerability, str) or not vulnerability:
        raise ValueError(ERROR)
    _day(now)
    if not isinstance(trusted, str) or not trusted:
        raise ValueError(ERROR)
    candidates = [
        statement for statement in vex["statements"]
        if statement["vulnerability"] == vulnerability
        and _product_matches(statement, query)
        and statement["updated"] <= now
    ]
    if not candidates:
        raise ValueError(ERROR)
    preferred = [item for item in candidates if item["supplier"] == trusted]
    pool = preferred if preferred else candidates
    pool = sorted(
        pool,
        key=lambda item: (item["updated"], PRECEDENCE[item["status"]]),
        reverse=True,
    )
    return pool[0]


def vex_digest(vex):
    """Return the order independent SHA-256 of every statement."""
    if not isinstance(vex, dict) or "statements" not in vex:
        raise ValueError(ERROR)
    parts = []
    for statement in vex["statements"]:
        product = statement["product"]
        coordinate = "/".join(
            [product["type"]] + ([product["namespace"]] if product["namespace"] else []) + [product["name"]]
        )
        if product["version"]:
            coordinate += "@" + product["version"]
        parts.append("|".join((coordinate, statement["vulnerability"], statement["status"],
                               statement["supplier"], statement["updated"])))
    parts.sort()
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()


def _digest(value):
    if not isinstance(value, str):
        raise ValueError(ERROR)
    given = value.strip().lower()
    if len(given) != 64 or set(given) - set("0123456789abcdef"):
        raise ValueError(ERROR)
    return given


def verify_digest(vex, digest):
    """Return True only when the pinned digest equals the whole digest."""
    given = _digest(digest)
    return hmac.compare_digest(given, vex_digest(vex))


def open_eval(vex_text, product, vulnerability, trusted, now, digest):
    """Open an evaluation in the ingest stage."""
    if not isinstance(trusted, str) or not trusted:
        raise ValueError(ERROR)
    return {
        "stage": "ingest",
        "vex_text": _text(vex_text),
        "product": _text(product),
        "vulnerability": _text(vulnerability),
        "trusted": _text(trusted),
        "now": _text(now),
        "digest": _digest(digest),
        "vex": None,
        "candidates": 0,
        "winner": None,
        "result": None,
    }


def advance_eval(session, stage):
    """Advance an evaluation exactly one stage."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError(ERROR)
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError(ERROR)
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target != current + 1:
        raise ValueError(ERROR)
    state = dict(session)
    state["stage"] = stage
    if stage == "parse":
        state["vex"] = parse_vex(state["vex_text"])
        if not verify_digest(state["vex"], state["digest"]):
            raise ValueError(ERROR)
    elif stage == "filter":
        query = parse_product(state["product"])
        state["candidates"] = sum(
            1 for statement in state["vex"]["statements"]
            if statement["vulnerability"] == state["vulnerability"]
            and _product_matches(statement, query)
            and statement["updated"] <= state["now"]
        )
        if state["candidates"] == 0:
            raise ValueError(ERROR)
    elif stage == "resolve":
        state["winner"] = resolve(state["vex"], state["product"], state["vulnerability"],
                                  state["trusted"], state["now"])
    else:
        winner = state["winner"]
        state["result"] = {
            "decision": winner["status"],
            "supplier": winner["supplier"],
            "updated": winner["updated"],
        }
    return state


def run_eval(vex_text, product, vulnerability, trusted, now, digest):
    """Walk every stage and return one atomic exploitability decision."""
    result = dict(_EMPTY)
    try:
        session = open_eval(vex_text, product, vulnerability, trusted, now, digest)
    except ValueError:
        return result
    result["stage"] = "parse"
    result["reason"] = "bad_vex"
    try:
        session = advance_eval(session, "parse")
    except ValueError:
        return result
    result["stage"] = "filter"
    result["reason"] = "no_statement"
    try:
        session = advance_eval(session, "filter")
    except ValueError:
        return result
    result["stage"] = "resolve"
    result["reason"] = "no_statement"
    try:
        session = advance_eval(session, "resolve")
    except ValueError:
        return result
    result["decision"] = session["winner"]["status"]
    result["supplier"] = session["winner"]["supplier"]
    result["updated"] = session["winner"]["updated"]
    result["stage"] = "verdict"
    result["reason"] = ""
    result["verdict"] = "decided"
    return result


__all__ = [
    "VERSION",
    "STAGES",
    "STATUSES",
    "PRECEDENCE",
    "MAX_STATEMENTS",
    "parse_product",
    "parse_vex",
    "resolve",
    "vex_digest",
    "verify_digest",
    "open_eval",
    "advance_eval",
    "run_eval",
]
