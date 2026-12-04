"""Public contract tests for vex statement evaluation."""

from __future__ import annotations

import hashlib

import pytest

from vex import (
    advance_eval,
    open_eval,
    parse_product,
    parse_vex,
    resolve,
    run_eval,
    vex_digest,
    verify_digest,
)

LODASH = "npm/lodash@4.17.21"
VULN = "cve-2021-23337"
VEX = "\n".join([
    LODASH + "|" + VULN + "|affected|acme|2026-11-01",
    LODASH + "|" + VULN + "|not_affected|acme|2026-11-20",
    LODASH + "|" + VULN + "|fixed|acme|2026-11-20",
    LODASH + "|" + VULN + "|fixed|other|2026-12-01",
    "maven/org.acme/lib@1.4.2|cve-2024-0001|under_investigation|acme|2026-11-10",
    LODASH + "|" + VULN + "|affected|acme|2026-12-10",
])


def digest_for(text):
    statements = parse_vex(text)["statements"]
    parts = []
    for item in statements:
        product = item["product"]
        coordinate = "/".join(
            [product["type"]] + ([product["namespace"]] if product["namespace"] else []) + [product["name"]]
        )
        if product["version"]:
            coordinate += "@" + product["version"]
        parts.append("|".join((coordinate, item["vulnerability"], item["status"],
                               item["supplier"], item["updated"])))
    return hashlib.sha256("\n".join(sorted(parts)).encode("utf-8")).hexdigest()


def test_product_and_statement_intake() -> None:
    assert parse_product(LODASH) == {
        "type": "npm", "namespace": None, "name": "lodash", "version": "4.17.21"}
    assert parse_product("maven/org.acme/lib@1.4.2")["namespace"] == "org.acme"
    assert parse_product("npm/lodash")["version"] is None
    with pytest.raises(ValueError):
        parse_product("npm/lodash@1.4.x")
    with pytest.raises(ValueError):
        parse_product("npm/lodash@1..2")
    with pytest.raises(ValueError):
        parse_vex(LODASH + "|" + VULN + "|unknown|acme|2026-11-01")
    with pytest.raises(ValueError):
        parse_vex(LODASH + "|" + VULN + "|fixed|acme|2026-13-01")
    with pytest.raises(ValueError):
        parse_vex(LODASH + "|" + VULN + "|fixed|acme")
    assert len(parse_vex(VEX)["statements"]) == 6


def test_resolve_prefers_trusted_and_newest() -> None:
    vex = parse_vex(VEX)
    winner = resolve(vex, LODASH, VULN, "acme", "2026-12-05")
    assert winner["status"] == "fixed"
    assert winner["updated"] == "2026-11-20"
    assert resolve(vex, LODASH, VULN, "beta", "2026-12-05")["supplier"] == "other"
    with pytest.raises(ValueError):
        resolve(vex, "npm/lodash@4.17.20", VULN, "acme", "2026-12-05")
    with pytest.raises(ValueError):
        resolve(vex, "npm/other/lodash@4.17.21", VULN, "acme", "2026-12-05")


def test_status_precedence_breaks_ties() -> None:
    vex = parse_vex(VEX)
    assert resolve(vex, LODASH, VULN, "acme", "2026-12-05")["status"] == "fixed"
    tie = parse_vex(LODASH + "|" + VULN + "|not_affected|acme|2026-11-20\n"
                    + LODASH + "|" + VULN + "|affected|acme|2026-11-20")
    assert resolve(tie, LODASH, VULN, "acme", "2026-12-05")["status"] == "not_affected"


def test_future_statements_are_ignored_and_digest_is_ordered() -> None:
    vex = parse_vex(VEX)
    assert resolve(vex, LODASH, VULN, "acme", "2026-12-05")["updated"] == "2026-11-20"
    assert resolve(vex, LODASH, VULN, "acme", "2026-11-15")["status"] == "affected"
    digest = vex_digest(vex)
    assert digest == digest_for(VEX)
    reordered = parse_vex("\n".join(reversed(VEX.split("\n"))))
    assert vex_digest(reordered) == digest
    assert verify_digest(vex, digest.upper()) is True
    flipped = digest[:-1] + ("0" if digest[-1] != "0" else "1")
    assert verify_digest(vex, flipped) is False
    with pytest.raises(ValueError):
        verify_digest(vex, digest[:63])


def test_evaluation_walks_every_stage() -> None:
    digest = digest_for(VEX)
    assert run_eval(VEX, LODASH, VULN, "acme", "2026-12-05", digest) == {
        "verdict": "decided",
        "stage": "verdict",
        "reason": "",
        "decision": "fixed",
        "supplier": "acme",
        "updated": "2026-11-20",
    }
    session = open_eval(VEX, LODASH, VULN, "acme", "2026-12-05", digest)
    with pytest.raises(ValueError):
        advance_eval(session, "filter")
    assert session["stage"] == "ingest"