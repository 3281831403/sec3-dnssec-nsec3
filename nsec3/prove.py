"""NSEC3 denial-of-existence helpers."""

from __future__ import annotations

import hashlib
import hmac
import re
from typing import Any

_SIGNING_CONTEXT = "nsec3-denial-v1"
_HEX_RE = re.compile(r"^[0-9A-F]+$")
_INTEGER_RE = re.compile(r"^[+-]?[0-9]+$")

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


def _split_types(raw_types: Any) -> list[str]:
    if raw_types is None:
        return []
    if isinstance(raw_types, str):
        tokens = re.split(r"[,\s]+", raw_types.strip())
    else:
        tokens = [str(item) for item in raw_types]
    return [token.strip().upper() for token in tokens if token and token.strip()]


def _parse_iterations(value: Any) -> int:
    """Coerce a declared iteration count, rejecting anything non-integral."""
    if isinstance(value, bool):
        raise ValueError("iterations must be an integer")
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not value.is_integer():
            raise ValueError("iterations must be a whole number")
        return int(value)
    if isinstance(value, str):
        text = value.strip()
        if not _INTEGER_RE.fullmatch(text):
            raise ValueError("iterations must be an integer")
        return int(text)
    raise ValueError("iterations must be an integer")


def _salt_text(salt: Any) -> str:
    if salt is None:
        return ""
    text = str(salt).strip().upper()
    return "" if text == "-" else text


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
        owner = str(rr.get("owner", "") or "").strip().upper()
        nxt = str(rr.get("next", "") or "").strip().upper()
        salt = _salt_text(rr.get("salt", ""))
        iterations = _parse_iterations(rr.get("iterations", 0))
        types = _split_types(rr.get("types", []))
        signature = str(rr.get("signature", "") or "").strip()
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
    return {
        "owner": owner.upper(),
        "next": nxt.upper(),
        "salt": _salt_text(salt),
        "iterations": _parse_iterations(iterations),
        "types": [] if types_token == "-" else _split_types(types_token),
        "signature": signature,
    }


def hash_name(name: str, salt: str, iterations: int) -> str:
    """Hash a domain name with the declared NSEC3 salt and iterations."""
    if isinstance(iterations, bool) or not isinstance(iterations, int):
        raise ValueError("iterations must be a non-negative integer")
    if iterations < 0:
        raise ValueError("iterations must be a non-negative integer")

    label = _norm_name(name)
    salt_bytes = _salt_text(salt).encode("utf-8")

    # Iteration zero is the initial salted SHA-1; every extra iteration hashes
    # the previous digest together with the same salt.
    digest = hashlib.sha1(label.encode("utf-8") + salt_bytes).digest()
    for _ in range(iterations):
        digest = hashlib.sha1(digest + salt_bytes).digest()
    return digest.hex().upper()


def _hex_int(value: Any) -> int | None:
    """Interpret a hash value as a full hexadecimal integer, or ``None``."""
    if value is None:
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, str):
        text = value.strip().upper()
    else:
        try:
            text = str(value).strip().upper()
        except (TypeError, ValueError):
            return None
    if not text or not _HEX_RE.fullmatch(text):
        return None
    return int(text, 16)


def _check_range(owner: int, nxt: int, value: int) -> bool:
    """Strict interval containment over the circular NSEC3 hash space."""
    if owner == nxt:
        return False
    if owner < nxt:
        # Ordinary interval: (owner, next); the endpoints are existing owners.
        return owner < value < nxt
    # Wrap-around final interval: values above owner or below next.
    return value > owner or value < nxt


def check_range(record: dict, hashed: str) -> bool:
    """Return whether a record interval truly covers the given hash."""
    if isinstance(record, str):
        try:
            record = parse_record(record)
        except (TypeError, ValueError):
            return False
    if not isinstance(record, dict):
        return False

    owner = _hex_int(record.get("owner"))
    nxt = _hex_int(record.get("next"))
    value = _hex_int(hashed)
    if owner is None or nxt is None or value is None:
        return False

    return _check_range(owner, nxt, value)


def check_iterations(iterations: int, policy: dict) -> bool:
    """Return whether the record iteration count is acceptable."""
    if isinstance(iterations, bool) or not isinstance(iterations, int):
        return False
    if iterations < 0:
        return False
    if isinstance(policy, int) and not isinstance(policy, bool):
        return policy >= 0 and iterations <= policy
    if not isinstance(policy, dict):
        return False

    limit = policy.get("max_iterations")
    if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
        return False
    return iterations <= limit


def check_wildcard(proof: dict, policy: dict | None = None) -> bool:
    """Validate a wildcard denial proof on its own, never via a plain range."""
    if not isinstance(proof, dict):
        return False

    try:
        qname = proof["qname"]
        closest = proof["closest"]
        next_closer = proof["next_closer"]
        raw_records = proof["records"]
    except (KeyError, TypeError):
        return False

    if not all(
        isinstance(value, str) and value.strip()
        for value in (qname, closest, next_closer)
    ):
        return False
    if not isinstance(raw_records, (list, tuple)) or not raw_records:
        return False

    try:
        records = [parse_record(rr) for rr in raw_records]
    except Exception:
        return False

    salt = records[0]["salt"]
    iterations = records[0]["iterations"]
    if isinstance(iterations, bool) or not isinstance(iterations, int) or iterations < 0:
        return False
    if any(item["salt"] != salt or item["iterations"] != iterations for item in records):
        return False
    if policy is not None and not check_iterations(iterations, policy):
        return False

    try:
        next_hash = hash_name(next_closer, salt, iterations)
        wildcard_hash = hash_name("*." + _norm_name(closest), salt, iterations)
    except (TypeError, ValueError):
        return False

    covers_next_closer = any(check_range(item, next_hash) for item in records)
    has_wildcard_owner = any(
        _hex_int(item["owner"]) == int(wildcard_hash, 16) for item in records
    )
    return covers_next_closer and has_wildcard_owner


def validate_policy(policy: dict) -> list[str]:
    """Return the list of problems in a verification policy."""
    if not isinstance(policy, dict):
        return ["policy is not a mapping"]
    problems: list[str] = []
    limit = policy.get("max_iterations")
    if limit is None:
        problems.append("missing iteration limit")
    elif isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
        problems.append("invalid iteration limit")
    if policy.get("require_salt") is not True:
        problems.append("missing salt requirement")
    if policy.get("check_wildcard") is not True:
        problems.append("missing wildcard requirement")
    return problems


def _signature_valid(record: dict, qname: str) -> bool:
    supplied = str(record.get("signature", "") or "").strip().upper()
    if not supplied:
        return False
    try:
        expected = _denial_signature(record, qname)
    except (TypeError, ValueError):
        return False
    return hmac.compare_digest(supplied.encode("utf-8"), expected.encode("ascii"))


def _verify(
    records: Any,
    qname: str,
    policy: dict,
    hashed: str | None = None,
) -> bool:
    if not isinstance(qname, str) or not qname.strip():
        return False
    if not isinstance(records, (list, tuple)) or not records:
        return False
    if validate_policy(policy):
        return False

    parsed: list[dict] = []
    for rr in records:
        try:
            parsed.append(parse_record(rr))
        except Exception:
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

    if policy.get("require_salt") is not True or not salt:
        return False

    if hashed is None:
        try:
            hashed = hash_name(qname, salt, iterations)
        except (TypeError, ValueError):
            return False
    hashed = str(hashed).upper()
    hashed_number = _hex_int(hashed)
    if hashed_number is None:
        return False

    # An endpoint equal to the queried hash identifies an existing name; the
    # interior of an NSEC3 interval is the only thing that proves absence.
    for item in parsed:
        if _hex_int(item.get("owner")) == hashed_number:
            return False
        if _hex_int(item.get("next")) == hashed_number:
            return False

    matched: dict | None = None
    for item in parsed:
        if check_range(item, hashed):
            matched = item
            break
    if matched is None:
        return False

    return _signature_valid(matched, qname)


def verify_denial(records: Any, qname: str, policy: dict) -> bool:
    """Verify a complete negative answer."""
    return _verify(records, qname, policy)


def denial_batch(answers: Any, policy: dict) -> dict:
    """Verify several negative answers independently."""
    results: list[bool] = []

    try:
        answer_iter = iter(answers)
    except TypeError:
        return {"results": [], "valid": 0, "total": 0}

    for answer in answer_iter:
        try:
            if not isinstance(answer, dict):
                results.append(False)
                continue

            qname = answer.get("qname")
            records = answer.get("records")
            if not isinstance(qname, str) or not qname or not records:
                results.append(False)
                continue

            # Each answer is verified against its own salt, iteration count and
            # qname; nothing is reused between answers.
            results.append(bool(_verify(records, qname, policy)))
        except Exception:
            results.append(False)

    valid = sum(1 for item in results if item)
    return {"results": results, "valid": valid, "total": len(results)}
