"""Public smoke tests for the endpoint profiling pipeline."""

from __future__ import annotations

import hashlib

import pytest

from nacprofile import (
    STAGES,
    apply_verdict,
    canonical_observation,
    match_evidence,
    normalize_evidence,
    observation_digest,
    parse_observation,
    profiling_profile,
    run_profiling,
    score_evidence,
)

MAC = "02-00-5a-11-3c-91"
AGENT = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15)"


def obs(dhcp=None, lldp=None, http=None, oui=None, mac=MAC):
    return {"mac": mac, "dhcp": dhcp, "lldp": lldp, "http": http, "oui": oui}


def test_profile_vocabulary_rules_and_defaults():
    front = profiling_profile()
    assert front["policy"] == "enforce" and front["default_policy"] == "enforce"
    assert front["profiles"] == ["windows", "phone", "printer", "camera", "android", "iot"]
    assert front["sources"] == ["dhcp", "lldp", "http", "oui"]
    assert front["confident_at"] == 60 and front["probable_at"] == 30
    assert front["ambiguity_gap"] == 15 and front["score_cap"] == 100
    assert front["rules"]["dhcp|MSFT 5.0"] == ("windows", 30)
    assert front["stages"] == list(STAGES)
    with pytest.raises(ValueError):
        profiling_profile("half")


def test_observation_shapes_and_required_evidence():
    parsed = parse_observation(obs(dhcp="MSFT 5.0", http=AGENT))
    assert parsed["mac"] == MAC and parsed["http"] == AGENT
    assert parse_observation(obs(oui="001a2b"))["oui"] == "001a2b"
    for bad in (
        obs(),
        obs(oui="001a2"),
        obs(oui="001a2g"),
        obs(dhcp=" padded"),
        obs(http="x" * 65),
        dict(obs(dhcp="MSFT 5.0"), extra=1),
        obs(mac="01-00-5a-11-3c-91"),
        obs(mac="02-00-5a-11-3c-9"),
    ):
        with pytest.raises(ValueError):
            parse_observation(bad)
    assert parse_observation(obs(http="x" * 64))["http"] == "x" * 64


def test_evidence_matching_and_unknown_records():
    state = match_evidence(normalize_evidence(parse_observation(obs(
        dhcp="MSFT 5.0", http="curl/8.0", oui="0026bb"
    ))))
    records = {record["source"]: record for record in state["evidence"]}
    assert records["dhcp"]["profile"] == "windows" and records["dhcp"]["weight"] == 30
    assert records["http"]["profile"] == "" and records["http"]["weight"] == 0
    assert records["oui"]["profile"] == "camera" and records["oui"]["weight"] == 30
    assert [record["source"] for record in state["evidence"]] == ["dhcp", "http", "oui"]


def test_scoring_thresholds_bonus_and_cap():
    two = score_evidence(match_evidence(normalize_evidence(parse_observation(obs(
        dhcp="MSFT 5.0", http="Mozilla/5.0 (Windows NT"
    )))))
    assert two["score"] == 60 and two["level"] == "confident" and two["profile"] == "windows"
    pair = score_evidence(match_evidence(normalize_evidence(parse_observation(obs(
        lldp="Cisco IP Phone", oui="001a2b"
    )))))
    assert pair["score"] == 85 and pair["profile"] == "phone"
    capped = score_evidence(match_evidence(normalize_evidence(parse_observation(obs(
        dhcp="MSFT 5.0", http="Mozilla/5.0 (Windows NT", lldp="Microsoft Windows"
    )))))
    assert capped["score"] == 100 and capped["level"] == "confident"


def test_verdicts_policy_ambiguity_and_digest():
    probable = obs(dhcp="MSFT 5.0", http="Mozilla/5.0 (X11; Linux", lldp="HP LaserJet")
    out = run_profiling(probable)
    assert out["profile"] == "printer" and out["score"] == 45
    assert out["ambiguous"] is False and out["level"] == "probable"
    assert out["result"] == "review"
    logged = run_profiling(probable, "log")
    assert logged["result"] == "logged"
    near = obs(dhcp="MSFT 5.0", http="Mozilla/5.0 (Windows NT", lldp="HP Color LaserJet")
    close = run_profiling(near)
    assert close["ambiguous"] is True and close["result"] == "review"
    assert canonical_observation({"b": 1, "a": [2, 3]}) == b'{"a":[2,3],"b":1}'
    assert observation_digest(probable) == hashlib.sha256(
        canonical_observation(probable)
    ).hexdigest()
    assert apply_verdict(
        score_evidence(match_evidence(normalize_evidence(parse_observation(obs(
            dhcp="MSFT 5.0", http="Mozilla/5.0 (Windows NT"
        ))))), "log"
    )["result"] == "logged"