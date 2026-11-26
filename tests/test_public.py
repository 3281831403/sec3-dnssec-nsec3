"""Public contract tests for the NSEC3 denial helpers."""

from nsec3.prove import (
    _denial_signature,
    check_range,
    check_wildcard,
    denial_batch,
    hash_name,
    parse_record,
)

_MOD = 1 << 160


def _around(value: str) -> tuple[str, str]:
    number = int(value, 16) % _MOD
    return f"{(number - 1) % _MOD:040X}", f"{(number + 1) % _MOD:040X}"


def _signed_record(
    hashed: str,
    qname: str,
    salt: str,
    iterations: int,
    types: tuple[str, ...] = ("A", "NS"),
) -> dict:
    owner, nxt = _around(hashed)
    record = {
        "owner": owner,
        "next": nxt,
        "salt": salt,
        "iterations": iterations,
        "types": list(types),
        "signature": "",
    }
    record["signature"] = _denial_signature(record, qname)
    return record


def _pick_name(tag: str, predicate, salt: str, iterations: int) -> tuple[str, str]:
    for index in range(10000):
        name = f"{tag}{index}.example."
        value = hash_name(name, salt, iterations)
        if predicate(value[:2]):
            return name, value
    raise AssertionError("could not find a name with the requested hash prefix")


def test_parse_record() -> None:
    record = parse_record("AA10 BB10 A1B2 3 A,NS,AAAA 0123ABCD")
    assert record["owner"] == "AA10"
    assert record["next"] == "BB10"
    assert record["salt"] == "A1B2"
    assert record["iterations"] == 3
    assert record["types"] == ["A", "NS", "AAAA"]
    assert record["signature"] == "0123ABCD"


def test_hash_name() -> None:
    base = hash_name("www.example.", "A1B2", 0)
    assert base == hash_name("WWW.EXAMPLE", "A1B2", 0)
    assert base != hash_name("www.example.", "B2C3", 0)
    assert base != hash_name("www.example.", "A1B2", 1)
    assert len(base) == 40
    assert all(char in "0123456789ABCDEF" for char in base)


def test_check_range() -> None:
    inside = {"owner": "1000", "next": "2000"}
    assert check_range(inside, "1500") is True
    assert check_range(inside, "2500") is False
    assert check_range(inside, "0500") is False

    edge = {"owner": "AA00", "next": "AA50"}
    assert check_range(edge, "AA20") is True
    assert check_range(edge, "AA99") is False

    wrap = {"owner": "F000", "next": "1000"}
    assert check_range(wrap, "F500") is True
    assert check_range(wrap, "0500") is True
    assert check_range(wrap, "2000") is False


def test_check_wildcard() -> None:
    salt = "A1B2"
    iterations = 2
    qname = "www.example."
    closest = "example."
    next_closer = "www.example."

    next_hash = hash_name(next_closer, salt, iterations)
    wildcard_hash = hash_name("*.example.", salt, iterations)
    cover_owner, cover_next = _around(next_hash)
    wildcard_next = _around(wildcard_hash)[1]

    cover = {
        "owner": cover_owner,
        "next": cover_next,
        "salt": salt,
        "iterations": iterations,
        "types": ["A"],
        "signature": "x",
    }
    wildcard = {
        "owner": wildcard_hash,
        "next": wildcard_next,
        "salt": salt,
        "iterations": iterations,
        "types": ["A"],
        "signature": "x",
    }

    proof = {
        "qname": qname,
        "closest": closest,
        "next_closer": next_closer,
        "records": [cover, wildcard],
    }
    assert check_wildcard(proof) is True

    incomplete = {
        "qname": qname,
        "closest": closest,
        "next_closer": next_closer,
        "records": [cover],
    }
    assert check_wildcard(incomplete) is False


def test_denial_batch_two_answers_independent() -> None:
    salt = "A1B2"
    iterations = 2
    policy = {
        "max_iterations": 10,
        "require_salt": True,
        "check_wildcard": True,
    }

    first_name, first_hash = _pick_name("alpha", lambda prefix: prefix < "40", salt, iterations)
    second_name, second_hash = _pick_name("beta", lambda prefix: prefix > "C0", salt, iterations)
    first_record = _signed_record(first_hash, first_name, salt, iterations)
    second_record = _signed_record(second_hash, second_name, salt, iterations)

    answers = [
        {"qname": first_name, "records": [first_record]},
        {"qname": second_name, "records": [second_record]},
    ]
    result = denial_batch(answers, policy)
    assert result["results"] == [True, True]
    assert result["valid"] == 2
    assert result["total"] == 2