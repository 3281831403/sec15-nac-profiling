"""Endpoint profiling: evidence normalization, rule matching, scoring and verdict."""

from __future__ import annotations

import hashlib
import json

ERROR = "invalid profiling observation"
STAGES = ("observe", "normalize", "match", "score", "verdict")
POLICIES = ("enforce", "log")
DEFAULT_POLICY = "enforce"
SOURCES = ("dhcp", "lldp", "http", "oui")
PROFILE_ORDER = ("iot", "android", "camera", "printer", "phone", "windows")
HEX = "0123456789abcdef"
MAX_TEXT = 64
CONFIDENT_AT = 60
PROBABLE_AT = 30
AMBIGUITY_GAP = 15
SCORE_CAP = 100
RULES = {
    ("dhcp", "MSFT 5.0"): ("windows", 20),
    ("dhcp", "android-dhcp"): ("android", 25),
    ("http", "Mozilla/5.0 (Windows NT"): ("windows", 20),
    ("http", "Mozilla/5.0 (X11; Linux"): ("iot", 25),
    ("lldp", "Cisco IP Phone"): ("phone", 40),
    ("lldp", "HP LaserJet"): ("printer", 45),
    ("lldp", "HP Color LaserJet"): ("printer", 46),
    ("lldp", "Microsoft Windows"): ("windows", 55),
    ("oui", "001a2b"): ("phone", 35),
    ("oui", "0026bb"): ("camera", 30),
    ("oui", "001b63"): ("printer", 30),
}


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= 32:
        raise ValueError(ERROR)
    if value != value.strip():
        raise ValueError(ERROR)
    for char in value:
        if not 32 <= ord(char) <= 126:
            raise ValueError(ERROR)
    return value


def _mac(value):
    text = _text(value, 17)
    if len(text) != 17:
        raise ValueError(ERROR)
    parts = text.split("-")
    if len(parts) != 6:
        raise ValueError(ERROR)
    for part in parts:
        if len(part) != 2 or any(char not in HEX for char in part):
            raise ValueError(ERROR)
    if int(parts[0], 16) % 2:
        raise ValueError(ERROR)
    return text


def canonical_observation(raw):
    """Serialize an observation into compact canonical bytes."""
    return json.dumps(raw, sort_keys=False, ensure_ascii=True, separators=(",", ":")).encode(
        "ascii"
    )


def observation_digest(raw):
    """Return the lowercase digest of the canonical observation."""
    return hashlib.sha256(canonical_observation(raw)).hexdigest()


def profiling_profile(policy=DEFAULT_POLICY):
    """Report the vocabulary, the rules and the scoring constants."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "default_policy": DEFAULT_POLICY,
        "policies": list(POLICIES),
        "sources": list(SOURCES),
        "profiles": list(PROFILE_ORDER),
        "rules": {"%s|%s" % pair: value for pair, value in RULES.items()},
        "confident_at": CONFIDENT_AT,
        "probable_at": PROBABLE_AT,
        "ambiguity_gap": AMBIGUITY_GAP,
        "score_cap": SCORE_CAP,
        "stages": list(STAGES),
    }


def parse_observation(raw):
    """Check the envelope, the address and every optional evidence source."""
    if not isinstance(raw, dict):
        raise ValueError(ERROR)
    if set(raw) != {"mac", "dhcp", "lldp", "http", "oui"}:
        raise ValueError(ERROR)
    out = {
        "state": "observe",
        "stage": "observe",
        "stages": list(STAGES[:1]),
        "source": raw,
        "mac": _mac(raw["mac"]),
        "dhcp": None,
        "lldp": None,
        "http": None,
        "oui": None,
        "evidence": [],
    }
    for source in ("dhcp", "lldp", "http"):
        value = raw[source]
        if value is not None:
            out[source] = _text(value, MAX_TEXT)
    if raw["oui"] is not None:
        oui = _text(raw["oui"], 6)
        if len(oui) < 6 or any(char not in HEX for char in oui):
            raise ValueError(ERROR)
        out["oui"] = oui
    if all(out[source] is None for source in SOURCES):
        raise ValueError(ERROR)
    return out


def normalize_evidence(state):
    """Order the evidence deterministically, one record per source."""
    if state.get("state") != "observe":
        return state
    evidence = []
    for source in SOURCES:
        value = state[source]
        if value is None:
            continue
        evidence.append({"source": source, "value": value})
    out = dict(state)
    out["evidence"] = evidence
    out["state"] = "normalized"
    out["stage"] = "normalize"
    out["stages"] = list(STAGES[:2])
    return out


def match_evidence(state):
    """Attach the rule profile and weight to every evidence record."""
    if state.get("state") != "normalized":
        return state
    matched = []
    for record in state["evidence"]:
        rule = RULES.get((record["source"], record["value"]))
        matched.append(
            {
                "source": record["source"],
                "value": record["value"],
                "profile": rule[0] if rule else "",
                "weight": rule[1] if rule else 0,
            }
        )
    out = dict(state)
    out["evidence"] = matched
    out["state"] = "matched"
    out["stage"] = "match"
    out["stages"] = list(STAGES[:3])
    return out


def score_evidence(state):
    """Aggregate weights per profile, add the multi source bonus and rank."""
    if state.get("state") != "matched":
        return state
    buckets = {}
    for record in state["evidence"]:
        if not record["profile"]:
            continue
        bucket = buckets.setdefault(record["profile"], {"score": 0, "sources": 0})
        bucket["score"] += record["weight"]
        bucket["sources"] += 1
    totals = {}
    for profile, bucket in buckets.items():
        totals[profile] = min(
            SCORE_CAP, bucket["score"] + 5 * (bucket["sources"] - 1)
        )
    ranked = sorted(
        totals.items(), key=lambda item: (-item[1], PROFILE_ORDER.index(item[0]))
    )
    top_profile = ranked[0][0] if ranked else ""
    top_score = ranked[0][1] if ranked else 0
    second_score = ranked[1][1] if len(ranked) > 1 else 0
    ambiguous = second_score >= PROBABLE_AT and top_score - second_score <= AMBIGUITY_GAP
    if top_score > CONFIDENT_AT:
        level = "confident"
    elif top_score >= PROBABLE_AT:
        level = "probable"
    else:
        level = "unknown"
    out = dict(state)
    out["totals"] = totals
    out["ranked"] = [{"profile": profile, "score": score} for profile, score in ranked]
    out["profile"] = top_profile
    out["score"] = top_score
    out["ambiguous"] = ambiguous
    out["level"] = level
    out["state"] = "scored"
    out["stage"] = "score"
    out["stages"] = list(STAGES[:4])
    return out


def apply_verdict(state, policy=DEFAULT_POLICY):
    """Convert the score level into a permit, review or logged decision."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if state.get("state") != "scored":
        return state
    if not state["profile"]:
        result = "unknown"
    elif state["ambiguous"]:
        result = "review"
    elif state["level"] == "confident":
        result = "permit" if policy == "enforce" else "logged"
    elif state["level"] == "probable":
        result = "logged"
    else:
        result = "unknown"
    out = dict(state)
    out["result"] = result
    out["policy"] = policy
    out["state"] = "decided"
    out["stage"] = "verdict"
    out["stages"] = list(STAGES)
    return out


def _reject(stage, reason):
    index = STAGES.index(stage)
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: index + 2]),
        "mac": "",
        "profile": "",
        "score": 0,
        "result": "",
        "evidence": [],
        "digest": "",
    }


def run_profiling(raw, policy=DEFAULT_POLICY):
    """Walk observe, normalize, match, score and verdict with rollback."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if not isinstance(raw, dict):
        return _reject("observe", "malformed_observation")
    try:
        parsed = parse_observation(raw)
    except ValueError:
        return _reject("observe", "malformed_observation")
    normalized = normalize_evidence(parsed)
    matched = match_evidence(normalized)
    scored = score_evidence(matched)
    decided = apply_verdict(scored, policy)
    return {
        "state": "published",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "mac": decided["mac"],
        "profile": decided["profile"],
        "score": decided["score"],
        "level": decided["level"],
        "result": decided["result"],
        "ambiguous": decided["ambiguous"],
        "evidence": decided["evidence"],
        "policy": policy,
        "digest": observation_digest(raw),
    }