"""Checks appended in 0.8.0 (ADR-0012): schema, consistency, expected identity, recomputation.

The first group shows that every release the producer writes passes them, in all three file
formats, with missing values, absent JSONL keys and Parquet dates. The second shows that each
of them rejects records that the producer would not write but that a trusted key signed.
Synthetic data only.
"""

from __future__ import annotations

import copy
import json
import random
from datetime import date
from pathlib import Path

import jsonschema
import pytest
from conftest import Workspace

from presidio_deident import contract
from presidio_deident.cli import main
from presidio_deident.policy import load_policy
from presidio_deident.release import EVIDENCE_FILE, RECORD_FILE, run_release, sign_record
from presidio_deident.verify import verify_history, verify_release

ROOT = Path(__file__).resolve().parents[1]
COLUMNS = [
    "id",
    "email",
    "name",
    "age",
    "zip",
    "opened",
    "signup",
    "country",
    "plan",
    "note",
    "created",
]

RICH_POLICY = """[release]
dataset_id = "acme-tickets-2026"
recipient = "lab-example"
signer = "acme-data-release"
released_at = "2026-11-08T00:00:00Z"

[[release.rights]]
source = "Acme support system export, October 2026"
basis = "Customer terms section 7: licence for AI training"

[columns]
id = { action = "pseudonymise", normalise = ["strip"] }
email = { action = "drop" }
name = { action = "drop" }
age = { action = "generalise", bin = 10, bottom = 18, top = 80 }
zip = { action = "generalise", prefix = 3 }
opened = { action = "generalise", date = "month" }
signup = { action = "generalise", date = "year" }
country = { action = "keep" }
plan = { action = "keep" }
note = { action = "scrub_text" }
created = { action = "keep" }

[[suppression]]
name = "opt-out"
file = "optout.txt"
column = "email"
normalise = ["strip", "lower"]
as_of = "2026-11-01"

[risk]
quasi_identifiers = ["age", "zip", "country", "created"]
sensitive = ["plan"]
"""


def _rows(seed: int, n: int) -> list[dict]:
    rnd = random.Random(seed)
    rows = []
    for i in range(n):
        row = {
            "id": f"T{i:05d}",
            "email": f"user{i}@example.com",
            "name": f"Person {i}",
            "age": rnd.randint(10, 95),
            "zip": f"{rnd.randint(10000, 99999)}",
            "opened": date(2026, rnd.randint(1, 12), rnd.randint(1, 28)),
            "signup": date(rnd.randint(2015, 2026), 1, 1),
            "country": rnd.choice(["DE", "FR", "BG", "US"]),
            "plan": rnd.choice(["free", "pro", "team"]),
            "note": rnd.choice(["all good", "call 415-555-0182", "mail a@example.com", ""]),
            "created": date(2026, rnd.randint(1, 2), 1),
        }
        for c in ("age", "zip", "opened", "plan", "note", "id"):
            if rnd.random() < 0.05:
                row[c] = None
        rows.append(row)
    return rows


def _write(path: Path, rows: list[dict], fmt: str, rnd: random.Random) -> None:
    if fmt == "csv":
        import csv

        with path.open("w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=COLUMNS, lineterminator="\n")
            w.writeheader()
            for r in rows:
                w.writerow({k: "" if v is None else str(v) for k, v in r.items()})
    elif fmt == "jsonl":
        with path.open("w", encoding="utf-8") as fh:
            for r in rows:
                out = {k: (v.isoformat() if isinstance(v, date) else v) for k, v in r.items()}
                if out["note"] is None and rnd.random() < 0.5:
                    del out["note"]  # an absent key is a missing value
                fh.write(json.dumps(out) + "\n")
    else:
        pa = pytest.importorskip("pyarrow")
        import pyarrow.parquet as pq

        schema = pa.schema(
            [
                ("id", pa.string()), ("email", pa.string()), ("name", pa.string()),
                ("age", pa.int64()), ("zip", pa.string()), ("opened", pa.date32()),
                ("signup", pa.date32()), ("country", pa.string()), ("plan", pa.string()),
                ("note", pa.string()), ("created", pa.date32()),
            ]
        )  # fmt: skip
        pq.write_table(pa.Table.from_pylist(rows, schema=schema), path)


def make_release(ws: Workspace, fmt: str, seed: int = 1, n: int = 400, name: str = "rel") -> Path:
    rnd = random.Random(seed)
    rows = _rows(seed, n)
    data = ws.root / f"data-{name}.{fmt}"
    _write(data, rows, fmt, rnd)
    (ws.root / "optout.txt").write_text("".join(f"user{i}@example.com\n" for i in range(0, n, 37)))
    ws.policy_file.write_text(RICH_POLICY)
    out = ws.root / name
    run_release(
        load_policy(ws.policy_file), data, out, sign_key=ws.sign_key, pseudonym_key=ws.pseudo_key
    )
    return out


def _verify(ws, rel, **kw):
    kw.setdefault("expect_dataset", "acme-tickets-2026")
    kw.setdefault("expect_recipient", "lab-example")
    kw.setdefault("recompute", True)
    return verify_release(rel, ws.trust, **kw)


def _failing(v) -> set[str]:
    return {n for n, ok, _ in v.checks if not ok}


def _resign(ws, rel: Path, record: dict) -> None:
    (rel / RECORD_FILE).write_text(json.dumps(record))
    (rel / EVIDENCE_FILE).write_text(json.dumps(sign_record(record, ws.sign_key)))


# --- every honest release passes -------------------------------------------------------------


@pytest.mark.parametrize("fmt", ["csv", "jsonl", "parquet"])
@pytest.mark.parametrize("seed", [1, 2, 3])
def test_producer_output_passes_all_new_checks(ws, fmt, seed):
    rel = make_release(ws, fmt, seed)
    v = _verify(ws, rel)
    assert v.ok, _failing(v)
    record = v.record
    assert record["rows"]["suppressed"] > 0 and "risk" in record
    assert any(c["missing"] for c in record["columns"])
    assert jsonschema.Draft202012Validator(contract.record_schema()).is_valid(record)


def test_committed_vectors_and_sample_pass(ws):
    import presidio_evidence as pe

    sample = ROOT / "examples" / "sample-release"
    trust = pe.load_trust_store((ROOT / "examples" / "sample-trust.json").read_text())
    assert verify_release(sample, trust, recompute=True).ok


def test_packaged_schema_is_the_published_one():
    published = json.loads((ROOT / "schemas" / "dataset-release.v1.json").read_text())
    assert contract.record_schema() == published


def test_history_with_expectations(ws):
    r1 = make_release(ws, "csv", 1, name="r1")
    assert verify_history(
        [r1], ws.trust, expect_dataset="acme-tickets-2026", expect_recipient="lab-example",
        recompute=True,
    ).ok  # fmt: skip
    h = verify_history([r1], ws.trust, expect_recipient="lab-other")
    assert not h.ok


# --- the built-in validator agrees with jsonschema -------------------------------------------


def _paths(doc, prefix=()):
    yield prefix
    if isinstance(doc, dict):
        for k, v in doc.items():
            yield from _paths(v, prefix + (k,))
    elif isinstance(doc, list):
        for i, v in enumerate(doc):
            yield from _paths(v, prefix + (i,))


def _get(doc, path):
    for p in path:
        doc = doc[p]
    return doc


def _mutations(record):
    for path in list(_paths(record)):
        if not path:
            continue
        parent, key = _get(record, path[:-1]), path[-1]
        value = parent[key]
        alternatives = [None, "x", 1, -1, True, [], {}]
        if isinstance(value, int) and not isinstance(value, bool):
            alternatives += [value + 1, value - 1]
        if isinstance(value, str):
            alternatives += [value + "x", value[:-1], "", value + "\n"]
        if isinstance(value, list):
            alternatives += [value + value[:1], []]
        for alt in alternatives:
            m = copy.deepcopy(record)
            _get(m, path[:-1])[key] = alt
            yield m
        m = copy.deepcopy(record)
        del _get(m, path[:-1])[key]
        yield m
        if isinstance(value, dict):
            m = copy.deepcopy(record)
            _get(m, path)["injected"] = 1
            yield m
    m = copy.deepcopy(record)
    m["injected"] = 1
    yield m


def test_validator_agrees_with_jsonschema(ws):
    record = verify_release(make_release(ws, "csv", 4, n=60), ws.trust).record
    oracle = jsonschema.Draft202012Validator(contract.record_schema())
    n = 0
    for m in _mutations(record):
        ours = not contract.schema_errors(m)
        theirs = oracle.is_valid(m)
        newline = any(isinstance(x, str) and x.endswith("\n") for x in _leaves(m))
        if newline:  # ECMA "$" does not match before a final newline; Python re.search does
            assert not ours or theirs
        else:
            assert ours == theirs, contract.schema_errors(m)
        n += 1
    assert n > 1000


def _leaves(doc):
    if isinstance(doc, dict):
        for k, v in doc.items():
            yield k
            yield from _leaves(v)
    elif isinstance(doc, list):
        for v in doc:
            yield from _leaves(v)
    else:
        yield doc


# --- re-signed records the producer would not write -----------------------------------------


def _edit(ws, rel, fn):
    record = json.loads((rel / RECORD_FILE).read_text())
    fn(record)
    _resign(ws, rel, record)
    return _verify(ws, rel)


def _col(record, name):
    return next(c for c in record["columns"] if c["name"] == name)


CASES = [
    ("root key", lambda r: r.update(extra=1), "record matches the dataset-release@1 schema"),
    ("tools key", lambda r: r["tools"].update(other="1"), "record fields are consistent"),
    ("rows in", lambda r: r["sources"][0].update(rows=r["sources"][0]["rows"] + 1), None),
    (
        "suppressed",
        lambda r: r["suppression"][0].update(rows_matched=r["suppression"][0]["rows_matched"] + 1),
        "record fields are consistent",
    ),
    ("keep changed", lambda r: _col(r, "country").update(changed=1), "record fields are consistent"),
    ("drop counts", lambda r: _col(r, "email").update(changed=0), "record fields are consistent"),
    ("min_k", lambda r: r["risk"].update(min_k=r["risk"]["min_k"] + 1), None),
    ("classes", lambda r: r["risk"].update(classes=r["risk"]["classes"] - 1), "record agrees with the output file"),
    ("min_l_cap", lambda r: r["risk"].update(min_l_cap=5), "record fields are consistent"),
    ("missing", lambda r: _col(r, "plan").update(missing=_col(r, "plan")["missing"] + 1), "record agrees with the output file"),
    ("bin width", lambda r: _col(r, "age")["generalise"].update(bin=5), "record agrees with the output file"),
    ("prefix", lambda r: _col(r, "zip")["generalise"].update(prefix=2), "record agrees with the output file"),
    ("date level", lambda r: _col(r, "opened")["generalise"].update(date="year"), "record agrees with the output file"),
    ("qi swap", lambda r: r["risk"].update(quasi_identifiers=["age", "zip", "plan", "created"], sensitive={}), None),
    ("recipient", lambda r: r.update(recipient="lab-other"), "record names the expected recipient"),
    ("dataset", lambda r: r.update(dataset_id="other-ds", release_id="other-ds@" + r["released_at"]), "record names the expected dataset"),
    ("scrub", lambda r: _col(r, "note").update(entities={}), "record fields are consistent"),
]  # fmt: skip


@pytest.mark.parametrize("name,fn,check", CASES, ids=[c[0] for c in CASES])
def test_resigned_edit_is_rejected(ws, name, fn, check):
    rel = make_release(ws, "csv", 5)
    v = _edit(ws, rel, fn)
    assert not v.ok
    if check is not None:
        assert check in _failing(v), _failing(v)


def test_declared_fields_still_pass(ws):
    """Rights, list dates and tool versions are declared: re-signed edits of them verify."""
    rel = make_release(ws, "csv", 6)
    v = _edit(ws, rel, lambda r: r["suppression"][0].update(as_of="2020-01-01"))
    assert v.ok, _failing(v)


def test_recompute_needs_one_output(ws):
    rel = make_release(ws, "csv", 7)
    data = next(p for p in rel.iterdir() if p.suffix == ".csv")
    copy_ = rel / "copy.csv"
    copy_.write_bytes(data.read_bytes())

    def two(r):
        r["outputs"].append(dict(r["outputs"][0], name="copy.csv"))
        r["outputs"][0]["rows"] = 0
        r["rows"].update(out=r["rows"]["out"] * 2, **{"in": r["rows"]["in"] + r["rows"]["out"]})

    v = _edit(ws, rel, two)
    assert not v.ok


def test_cli_notes_and_json(ws, capsys):
    rel = make_release(ws, "csv", 8)
    assert main(["verify", str(rel), "--trust", str(ws.trust_file)]) == 0
    out = capsys.readouterr().out
    assert out.count("note ") == 3 and "VERIFIED" in out
    args = ["verify", str(rel), "--trust", str(ws.trust_file), "--json", "--recompute"]
    args += ["--expect-dataset", "acme-tickets-2026", "--expect-recipient", "lab-example"]
    assert main(args) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["recomputed"] is True
    assert doc["expected"] == {"dataset_id": "acme-tickets-2026", "recipient": "lab-example"}
    assert main(args[:-1] + ["lab-other"]) == 1


# --- regressions from the 0.8.0 review ------------------------------------------------------


def _simple_release(ws, policy_columns: str, csv_text: str, name="rel", fname="data.csv"):
    ws.policy_file.write_text(
        '[release]\ndataset_id = "d1"\nrecipient = "lab-example"\nsigner = "acme-data-release"\n'
        'released_at = "2026-11-08T00:00:00Z"\n\n[columns]\n' + policy_columns
    )
    data = ws.root / fname
    if isinstance(csv_text, bytes):
        data.write_bytes(csv_text)
    else:
        data.write_text(csv_text, encoding="utf-8")
    out = ws.root / name
    run_release(
        load_policy(ws.policy_file), data, out, sign_key=ws.sign_key, pseudonym_key=ws.pseudo_key
    )
    return out


def _passes(ws, rel, **kw):
    v = verify_release(rel, ws.trust, recompute=True, **kw)
    return v.ok, _failing(v)


def test_pseudonymised_column_with_drop_normalisation_passes(ws):
    rel = _simple_release(
        ws, 'email = { action = "pseudonymise", normalise = ["drop-email"] }\n', "email\na@b.cc\n"
    )
    assert _passes(ws, rel)[0]


@pytest.mark.parametrize("fmt", ["csv", "parquet"])
def test_every_column_dropped_passes(ws, fmt):
    if fmt == "csv":
        rel = _simple_release(ws, 'a = { action = "drop" }\n', "a\nx\ny\n")
    else:
        pa = pytest.importorskip("pyarrow")
        import pyarrow.parquet as pq

        pq.write_table(pa.table({"a": ["x", "y"]}), ws.root / "data.parquet")
        rel = _simple_release(
            ws,
            'a = { action = "drop" }\n',
            (ws.root / "data.parquet").read_bytes(),
            fname="data.parquet",
        )
    assert _passes(ws, rel)[0]


def test_double_bom_header_passes(ws):
    rel = _simple_release(ws, '"\\ufeffa" = { action = "keep" }\n', "﻿﻿a\nx\n\n")
    assert _passes(ws, rel)[0]


def test_long_scrubbed_cell_passes(ws):
    body = "mail a@b.cc " * 10000  # about 120,000 characters, lengthened by the placeholders
    rel = _simple_release(ws, 'body = { action = "scrub_text" }\n', f'body\n"{body}"\n')
    assert _passes(ws, rel)[0]


def test_hostile_values_fail_without_exception(ws):
    rel = make_release(ws, "csv", 9, n=50)
    data = next(p for p in rel.iterdir() if p.suffix == ".csv")
    text = data.read_text().splitlines()
    header = text[0].split(",")
    age = header.index("age")
    row = text[1].split(",")
    row[age] = "1" * 5000  # int() refuses more than 4,300 digits
    text[1] = ",".join(row)
    data.write_text("\n".join(text) + "\n")
    record = json.loads((rel / RECORD_FILE).read_text())
    from presidio_deident.release import sha256_file

    record["outputs"][0]["sha256"], record["outputs"][0]["bytes"] = sha256_file(data)
    _resign(ws, rel, record)
    ok, failing = _passes(ws, rel)
    assert not ok and failing == {"record agrees with the output file"}


def test_parquet_date_out_of_range_fails_without_exception(ws, tmp_path):
    pa = pytest.importorskip("pyarrow")
    import pyarrow.parquet as pq

    bad = tmp_path / "bad.parquet"
    pq.write_table(pa.table({"d": pa.array([2**31 - 1], pa.date32())}), bad)
    record = {"columns": [{"name": "d", "action": "keep", "changed": 0, "missing": 0}],
              "outputs": [{"rows": 1}]}  # fmt: skip
    errors = contract.recompute_errors(record, bad)
    assert errors and "cannot represent" in errors[0]


def test_min_l_rules():
    base = {"quasi_identifiers": ["a"], "rows": 4, "classes": 2, "min_k": 2, "unique_rows": 0,
            "rows_by_class_size": {"1": 0, "2": 4, "3-4": 0, "5-9": 0, "10-99": 0, "100+": 0},
            "min_l_cap": 10}  # fmt: skip
    ok = dict(base, sensitive={"s": {"min_l": 1, "classes_with_one_value": 1}})
    assert not contract._risk_consistency(ok, ["a", "s"], 4)
    for bad in (
        {"min_l": 1, "classes_with_one_value": 0},
        {"min_l": 2, "classes_with_one_value": 1},
    ):
        assert contract._risk_consistency(dict(base, sensitive={"s": bad}), ["a", "s"], 4)
    empty = dict(base, rows=0, classes=0, min_k=0,
                 rows_by_class_size=dict.fromkeys(base["rows_by_class_size"], 0),
                 sensitive={"s": {"min_l": 5, "classes_with_one_value": 0}})  # fmt: skip
    assert contract._risk_consistency(empty, ["a", "s"], 0)


def test_band_labels_are_canonical():
    g = {"bin": 10}
    assert contract._band_ok("30-39", g)
    assert not contract._band_ok("030-039", g) and not contract._band_ok("-0-9", g)
    assert not contract._band_ok("1" * 5000, g)


def test_history_records_only_with_recompute_is_an_error(ws, capsys):
    rel = make_release(ws, "csv", 10)
    args = ["history", str(rel), "--trust", str(ws.trust_file), "--records-only", "--recompute"]
    assert main(args) == 2


def test_recompute_without_pyarrow_could_not_run(ws, monkeypatch):
    rel = make_release(ws, "parquet", 11, n=30)
    from presidio_deident.errors import DeidentError

    def missing():
        raise DeidentError("Parquet needs the 'parquet' extra")

    monkeypatch.setattr(contract, "_pyarrow", missing)
    args = ["verify", str(rel), "--trust", str(ws.trust_file), "--recompute"]
    assert main(args) == 2


def test_huge_integer_band_in_jsonl_passes(ws):
    rel = _simple_release(
        ws,
        'a = { action = "generalise", bin = 10 }\n',
        '{"a": 10000000000000000000000000000000000000000}\n',
        fname="x.jsonl",
    )
    assert _passes(ws, rel)[0]
