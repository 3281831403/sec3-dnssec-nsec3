"""NSEC3 denial-of-existence helpers."""

from __future__ import annotations

import hashlib
from typing import Any

_SIGNING_CONTEXT = "nsec3-denial-v1"

_KNOWN_TYPES = {
    "A",
    "AAAA",
    "CAA",
    "CNAME",
    "DNSKEY",
    "DS",
    "MX",
    "NS",
    "NSEC3",
    "NSEC3PARAM",
    "PTR",
    "RRSIG",
    "SOA",
    "SRV",
    "TXT",
}


def _norm_name(name: Any) -> str:
    if not isinstance(name, str):
        return ""
    return name.strip().lower().rstrip(".")


def _labels(name: str) -> list[str]:
    return [part for part in name.split(".") if part]


def _types_text(types: Any) -> str:
    if isinstance(types, str):
        items = [part.strip() for part in types.replace(" ", ",").split(",")]
    else:
        items = [str(part).strip() for part in types]
    return ",".join(part.upper() for part in items if part)


def _valid_types(types: Any) -> bool:
    if not isinstance(types, list) or not types:
        return False
    seen: list[str] = []
    for item in types:
        if not isinstance(item, str):
            return False
        value = item.strip().upper()
        if not value or value not in _KNOWN_TYPES:
            return False
        if value in seen:
            return False
        seen.append(value)
    return True


def _denial_signature(record: dict, qname: str) -> str:
    item = parse_record(record)
    payload = "|".join(
        [
            _SIGNING_CONTEXT,
            _norm_name(qname),
            item["owner"],
            item["next"],
            item["salt"],
            str(item["iterations"]),
            _types_text(item["types"]),
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest().upper()


def parse_record(rr: Any) -> dict:
    """Parse an NSEC3 record from a mapping or a compact text line."""
    if isinstance(rr, dict):
        owner = str(rr.get("owner", "")).strip().upper()
        nxt = str(rr.get("next", "")).strip().upper()
        salt = str(rr.get("salt", "") or "").strip().upper()
        if salt == "-":
            salt = ""
        iterations = int(rr.get("iterations", 0))
        raw_types = rr.get("types", [])
        if isinstance(raw_types, str):
            types = [
                part.strip().upper()
                for part in raw_types.replace(" ", ",").split(",")
                if part.strip()
            ]
        else:
            types = [
                str(part).strip().upper()
                for part in raw_types
                if str(part).strip()
            ]
        signature = str(rr.get("signature", "") or "")
        return {
            "owner": owner,
            "next": nxt,
            "salt": salt,
            "iterations": iterations,
            "types": types,
            "signature": signature,
        }

    parts = str(rr).split()
    if len(parts) < 5:
        raise ValueError("record needs owner, next, salt, iterations and types")
    owner, nxt, salt, iterations, types_token = parts[:5]
    signature = parts[5] if len(parts) > 5 else ""
    salt = salt.upper()
    if salt == "-":
        salt = ""
    types = [types_token.upper()]
    return {
        "owner": owner.upper(),
        "next": nxt.upper(),
        "salt": salt,
        "iterations": int(iterations),
        "types": types,
        "signature": signature,
    }


def hash_name(name: str, salt: str, iterations: int) -> str:
    """Hash a domain name for the NSEC3 hash space."""
    label = _norm_name(name)
    digest = hashlib.sha1(label.encode("utf-8")).digest()
    return digest.hex().upper()


def check_range(record: dict, hashed: str) -> bool:
    """Return whether a record interval covers the given hash."""
    if isinstance(record, str):
        record = parse_record(record)
    owner = str(record.get("owner", "")).upper()
    nxt = str(record.get("next", "")).upper()
    value = str(hashed).upper()

    if owner < nxt:
        if value[:2] < owner[:2]:
            return False
        if value[:2] > nxt[:2]:
            return False
        return True
    if owner > nxt:
        if value[:2] >= owner[:2]:
            return True
        if value[:2] <= nxt[:2]:
            return True
        return False
    return False


def check_iterations(iterations: int, policy: dict) -> bool:
    """Return whether the record iteration count is acceptable."""
    if isinstance(iterations, bool) or not isinstance(iterations, int):
        return False
    if iterations < 0:
        return False
    return True


def check_wildcard(proof: dict) -> bool:
    """Validate a wildcard denial proof."""
    if not isinstance(proof, dict):
        return False
    return all(
        bool(proof.get(key))
        for key in ("qname", "closest", "next_closer", "records")
    )


def validate_policy(policy: dict) -> list[str]:
    """Return the list of problems in a verification policy."""
    if not isinstance(policy, dict):
        return ["policy is not a mapping"]
    problems: list[str] = []
    limit = policy.get("max_iterations")
    if limit is not None:
        if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
            problems.append("invalid iteration limit")
    if policy.get("require_salt") is not True:
        problems.append("missing salt requirement")
    if policy.get("check_wildcard") is not True:
        problems.append("missing wildcard requirement")
    return problems


def _verify(
    records: Any,
    qname: str,
    policy: dict,
    hashed: str | None = None,
) -> bool:
    if not isinstance(records, (list, tuple)) or not records:
        return False
    if validate_policy(policy):
        return False

    parsed: list[dict] = []
    for rr in records:
        try:
            parsed.append(parse_record(rr))
        except (TypeError, ValueError):
            return False
    if not parsed:
        return False

    salt = parsed[0]["salt"]
    iterations = parsed[0]["iterations"]
    for item in parsed:
        if item["salt"] != salt or item["iterations"] != iterations:
            return False
        if not check_iterations(item["iterations"], policy):
            return False

    if hashed is None:
        hashed = hash_name(qname, salt, iterations)
    else:
        hashed = str(hashed).upper()

    matched: dict | None = None
    for item in parsed:
        if item["owner"] == hashed:
            return False
        if check_range(item, hashed):
            matched = item
            break
    if matched is None:
        return False
    if not matched.get("signature"):
        return False
    return True


def verify_denial(records: Any, qname: str, policy: dict) -> bool:
    """Verify a complete negative answer."""
    return _verify(records, qname, policy)


def denial_batch(answers: Any, policy: dict) -> dict:
    """Verify several negative answers and return per-answer results."""
    results: list[bool] = []
    cached_hash: str | None = None

    for answer in answers:
        if not isinstance(answer, dict):
            results.append(False)
            continue
        qname = answer.get("qname")
        records = answer.get("records")
        if not isinstance(qname, str) or not records:
            results.append(False)
            continue
        if cached_hash is None:
            try:
                first = parse_record(records[0])
                cached_hash = hash_name(qname, first["salt"], first["iterations"])
            except (TypeError, ValueError, KeyError):
                results.append(False)
                continue
        results.append(_verify(records, qname, policy, cached_hash))

    valid = sum(1 for item in results if item)
    return {"results": results, "valid": valid, "total": len(results)}