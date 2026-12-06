"""Verify a release directory offline: signature, subject binding, record hash and file hashes.

Fail-closed: every check must pass, and anything malformed is a failure, not a warning.
Files in the directory that the record does not list are reported but do not fail the
release; a buyer may keep other files beside it.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

import presidio_evidence as pe

from . import FRAMEWORK, RECORD_SCHEMA, contract
from .errors import DeidentError
from .policy import ID_RE, TIMESTAMP_RE
from .release import EVIDENCE_FILE, RECORD_FILE, sha256_file

MAX_JSON_BYTES = 8 << 20
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
REF_KEYS = set(pe.EVIDENCE_REF_FIELDS) | {"framework"}


@dataclass
class Verification:
    ok: bool = True
    checks: list[tuple[str, bool, str]] = field(default_factory=list)
    extra_files: list[str] = field(default_factory=list)
    record: dict | None = None
    record_hash: str | None = None
    expected: dict = field(default_factory=lambda: {"dataset_id": None, "recipient": None})
    recomputed: bool = False

    def check(self, name: str, passed: bool, detail: str = "") -> bool:
        self.checks.append((name, bool(passed), detail))
        self.ok = self.ok and bool(passed)
        return bool(passed)


def _plain_name(name: object) -> bool:
    return (
        isinstance(name, str)
        and name not in ("", ".", "..")
        and "/" not in name
        and "\\" not in name
        and "\x00" not in name
    )


def read_json(path: Path) -> dict:
    """A JSON object from a regular file of bounded size; ValueError otherwise."""
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"{path.name} is missing or not a regular file")
    if path.stat().st_size > MAX_JSON_BYTES:
        raise ValueError(f"{path.name} is too large")
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except RecursionError:
        raise ValueError(f"{path.name} is nested too deeply") from None
    if not isinstance(doc, dict):
        raise ValueError(f"{path.name} is not a JSON object")
    return doc


def _count(x: object) -> bool:
    return isinstance(x, int) and not isinstance(x, bool) and x >= 0


def _rows_add_up(record: dict) -> bool:
    rows = record.get("rows")
    outs = record.get("outputs")
    if not isinstance(rows, dict) or not all(
        _count(rows.get(k)) for k in ("in", "suppressed", "out")
    ):
        return False
    if not isinstance(outs, list) or not all(
        isinstance(o, dict) and _count(o.get("rows")) for o in outs
    ):
        return False
    listed = sum(o["rows"] for o in outs)
    return rows["in"] == rows["suppressed"] + rows["out"] and listed == rows["out"]


def verify_record(
    directory: Path,
    trust: dict,
    *,
    expect_dataset: str | None = None,
    expect_recipient: str | None = None,
) -> Verification:
    """Signature and record checks only (no data files).

    The expected dataset and recipient are compared only when given; ``expected`` in the result
    records which were, so that a caller can tell "verified" from "verified for me"."""
    v = Verification()
    v.expected = {"dataset_id": expect_dataset, "recipient": expect_recipient}
    try:
        record = read_json(directory / RECORD_FILE)
        envelope = read_json(directory / EVIDENCE_FILE)
    except (OSError, ValueError) as exc:
        v.check("release files readable", False, str(exc))
        return v
    v.record = record
    v.check("record schema", record.get("schema") == RECORD_SCHEMA, str(record.get("schema")))
    for key in ("dataset_id", "recipient", "signer"):
        value = record.get(key)
        v.check(
            f"record {key} is an identifier",
            isinstance(value, str) and bool(ID_RE.fullmatch(value)),
        )
    released = record.get("released_at")
    v.check(
        "record released_at is a UTC timestamp",
        isinstance(released, str) and bool(TIMESTAMP_RE.fullmatch(released)),
    )
    try:
        digest = pe.content_hash(record)
    except (pe.EvidenceError, TypeError, ValueError) as exc:
        v.check("record canonical", False, str(exc))
        return v
    v.record_hash = digest
    try:
        results = pe.verify_envelope(envelope, trust, expected_framework=FRAMEWORK)
    except pe.EvidenceError as exc:
        v.check("envelope well-formed", False, str(exc))
        return v
    if not v.check("exactly one signed ref", len(results) == 1, f"{len(results)} refs"):
        return v
    (res,) = results
    ref = res.ref
    v.check("signature (evidence-ref@3, trusted signer)", res.verified, res.reason)
    v.check("ref signs this record", ref.content_hash == digest)
    v.check("ref names this dataset", ref.item_id == record.get("dataset_id"))
    v.check("ref signer is the record signer", ref.signer == record.get("signer"))
    v.check("ref points at release.json", ref.ledger_ref == RECORD_FILE)
    # evidence-ref@3 signs the hash, signer, framework, item and tier only. The other
    # envelope fields are unsigned, so they must repeat what the signed record says.
    tools = record.get("tools") if isinstance(record.get("tools"), dict) else {}
    v.check(
        "unsigned envelope fields match the record",
        ref.claimed_at == record.get("released_at")
        and envelope.get("generated_at") == record.get("released_at")
        and ref.source == envelope.get("source") == "presidio-deident"
        and ref.source_version == envelope.get("source_version") == tools.get("presidio-deident")
        and set(envelope) == {"schema", "source", "source_version", "generated_at", "evidence"}
        and set(envelope["evidence"][0]) == REF_KEYS,
    )
    v.check("row counts add up", _rows_add_up(record))
    parents = record.get("parents", [])
    v.check(
        "parents are record hashes",
        isinstance(parents, list)
        and bool(parents) == ("parents" in record)
        and all(isinstance(p, str) and _HEX64.fullmatch(p) for p in parents),
    )
    v.check(
        "release id names the dataset and time",
        isinstance(record.get("release_id"), str)
        and record["release_id"] == f"{record.get('dataset_id')}@{record.get('released_at')}",
    )
    # Appended in 0.8.0 (ADR-0012). Every record the producer writes passes both.
    errors = _guarded(contract.schema_errors, record)
    v.check("record matches the dataset-release@1 schema", not errors, "; ".join(errors[:3]))
    if errors:
        v.check("record fields are consistent", False, "not checked: the schema check failed")
    else:
        errors = _guarded(contract.consistency_errors, record)
        v.check("record fields are consistent", not errors, "; ".join(errors[:3]))
    if expect_dataset is not None:
        v.check(
            "record names the expected dataset",
            record.get("dataset_id") == expect_dataset,
            f"record: {record.get('dataset_id')!r}",
        )
    if expect_recipient is not None:
        v.check(
            "record names the expected recipient",
            record.get("recipient") == expect_recipient,
            f"record: {record.get('recipient')!r}",
        )
    return v


def verify_release(
    directory: Path,
    trust: dict,
    *,
    check_files: bool = True,
    expect_dataset: str | None = None,
    expect_recipient: str | None = None,
    recompute: bool = False,
) -> Verification:
    """All record checks, then the files. With ``recompute``, the output file is also read and
    the parts of the record that follow from it are compared (contract.recompute_errors).

    Raises DeidentError when recomputation cannot run at all (a Parquet output without the
    'parquet' extra); the CLI reports that as exit 2."""
    v = verify_record(
        directory, trust, expect_dataset=expect_dataset, expect_recipient=expect_recipient
    )
    if not check_files or v.record is None:
        return v
    outputs = v.record.get("outputs")
    if not v.check("record lists output files", isinstance(outputs, list) and bool(outputs)):
        return v
    listed = set()
    for entry in outputs:
        name = entry.get("name") if isinstance(entry, dict) else None
        plain = _plain_name(name) and name not in (RECORD_FILE, EVIDENCE_FILE)
        if not v.check("output file name is plain", plain, repr(name)):
            continue
        if not v.check(f"{name} listed once", name not in listed):
            continue
        listed.add(name)
        path = directory / name
        if not v.check(f"{name} present", path.is_file() and not path.is_symlink()):
            continue
        try:
            got, size = sha256_file(path)
        except OSError as exc:
            v.check(f"{name} readable", False, exc.strerror or "")
            continue
        v.check(f"{name} sha256", got == entry.get("sha256"))
        v.check(f"{name} size", size == entry.get("bytes"))
    if recompute:
        _recompute(v, directory, outputs)
    v.extra_files = sorted(
        p.name for p in directory.iterdir() if p.name not in listed | {RECORD_FILE, EVIDENCE_FILE}
    )
    return v


def _recompute(v: Verification, directory: Path, outputs: list) -> None:
    # A release that already failed is not read: the result is a failure either way, and a
    # second failure would only repeat the first. ``recomputed`` then stays false.
    if not v.ok:
        return
    v.recomputed = True
    if len(outputs) != 1:
        v.check("record agrees with the output file", False, "needs exactly one output file")
        return
    errors = _guarded(contract.recompute_errors, v.record, directory / outputs[0]["name"])
    v.check("record agrees with the output file", not errors, "; ".join(errors[:3]))


def _guarded(fn, *args) -> list[str]:
    """Fail closed: an unexpected exception on a hostile input is a failed check that names the
    exception type only (its message could quote a value). A missing optional dependency is
    not caught: the command could not run (exit 2)."""
    try:
        return fn(*args)
    except DeidentError:
        raise
    except Exception as exc:  # noqa: BLE001
        return [f"could not be checked ({type(exc).__name__})"]


@dataclass
class History(Verification):
    releases: list[tuple[str, Verification]] = field(default_factory=list)
    order: list[str] = field(default_factory=list)  # release ids, oldest first


def verify_history(
    directories: list[Path],
    trust: dict,
    *,
    check_files: bool = True,
    expect_dataset: str | None = None,
    expect_recipient: str | None = None,
    recompute: bool = False,
) -> History:
    """Verify releases of one dataset to one recipient as a chain.

    Every release must verify on its own, all must carry the same dataset id and recipient, every
    ``parents`` entry must be the record hash of a release in the set, and a parent must be
    released before its child. Releases without parents are roots; a chain has exactly one.
    """
    h = History()
    h.expected = {"dataset_id": expect_dataset, "recipient": expect_recipient}
    h.recomputed = recompute and check_files
    by_hash: dict[str, dict] = {}
    for d in directories:
        v = verify_release(
            d,
            trust,
            check_files=check_files,
            expect_dataset=expect_dataset,
            expect_recipient=expect_recipient,
            recompute=recompute and check_files,
        )
        h.releases.append((str(d), v))
        h.check(f"{d.name} verifies", v.ok)
        if v.ok:
            by_hash[v.record_hash] = v.record
    if not h.ok:
        return h
    h.check("no release is listed twice", len(by_hash) == len(directories))
    datasets = {r["dataset_id"] for r in by_hash.values()}
    h.check("one dataset", len(datasets) == 1, ", ".join(sorted(datasets)))
    recipients = {r["recipient"] for r in by_hash.values()}
    h.check("one recipient", len(recipients) == 1, ", ".join(sorted(recipients)))
    roots = [x for x, r in by_hash.items() if not r.get("parents")]
    h.check("exactly one root release", len(roots) == 1, f"{len(roots)} roots")
    for r in by_hash.values():
        for p in r.get("parents", []):
            parent = by_hash.get(p)
            if h.check(f"{r['release_id']}: parent {p[:12]} is in the set", parent is not None):
                h.check(
                    f"{r['release_id']}: parent released earlier",
                    parent["released_at"] < r["released_at"],
                )
    h.order = [r["release_id"] for r in sorted(by_hash.values(), key=lambda r: r["released_at"])]
    return h
