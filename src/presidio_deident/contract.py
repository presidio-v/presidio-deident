"""Checks appended to the verification contract in 0.8.0 (ADR-0012).

Three groups, all reading only what the recipient holds:

- ``schema_errors``: the record against ``dataset-release@1`` as published in
  ``schemas/dataset-release.v1.json``, closed at every level. A small interpreter for the
  keywords that schema uses, so that verification needs no JSON Schema library.
- ``consistency_errors``: rules between fields that every record the producer writes obeys,
  for example that a dropped column's changed and missing counts add up to the output rows.
- ``recompute_errors``: the parts of the record that follow from the output file: its rows,
  its columns, the missing counts, the form of pseudonyms and generalised values, and the
  risk report.

Every function returns a list of short error strings (empty when the check passes). They name
fields and columns, never cell values.
"""

from __future__ import annotations

import json
import re
from functools import cache
from importlib import resources
from pathlib import Path

from .errors import DeidentError
from .risk import BANDS, L_CAP, RiskAccumulator
from .tables import FORMATS, _pyarrow, is_missing, open_table

CSV_FIELD_LIMIT = 1 << 22  # scrub_text may lengthen a cell beyond csv's default 131,072
MAX_ERRORS = 20  # report at most this many per check; the first one is enough to fail
TOOLS = {"presidio-deident", "presidio-evidence", "pyarrow"}
_PSEUDONYM = re.compile(r"[0-9a-f]{32}")
_YEAR = re.compile(r"[0-9]{4}")
_MONTH = re.compile(r"[0-9]{4}-(0[1-9]|1[0-2])")
_BAND = re.compile(r"(-?[0-9]+)(?:-(-?[0-9]+))?")


@cache
def record_schema() -> dict:
    text = (
        resources.files(__package__)
        .joinpath("schemas/dataset-release.v1.json")
        .read_text(encoding="utf-8")
    )
    return json.loads(text)


# --- schema ---------------------------------------------------------------------------------


def _is_type(value: object, name: str) -> bool:
    if name == "object":
        return isinstance(value, dict)
    if name == "array":
        return isinstance(value, list)
    if name == "string":
        return isinstance(value, str)
    if name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if name == "boolean":
        return isinstance(value, bool)
    raise ValueError(f"schema type {name} is not supported")


def _pattern(p: str) -> re.Pattern:
    # JSON Schema patterns are ECMA-262 and searched; "$" must not match before a final newline.
    return re.compile(p[:-1] + r"\Z" if p.endswith("$") else p)


_KNOWN = {
    "$schema", "$id", "$defs", "$ref", "title", "description", "type", "properties",
    "additionalProperties", "required", "items", "minItems", "pattern", "const", "enum",
    "minimum", "minLength", "maxLength", "minProperties",
}  # fmt: skip


def _validate(value: object, schema: dict, root: dict, path: str, errors: list[str]) -> None:
    if len(errors) >= MAX_ERRORS:
        return
    unknown = set(schema) - _KNOWN
    if unknown:
        raise ValueError(f"schema keyword(s) not supported: {', '.join(sorted(unknown))}")
    if "$ref" in schema:
        ref = schema["$ref"]
        if not ref.startswith("#/$defs/"):
            raise ValueError(f"schema reference {ref} is not supported")
        _validate(value, root["$defs"][ref.removeprefix("#/$defs/")], root, path, errors)
    where = path or "record"
    if "type" in schema and not _is_type(value, schema["type"]):
        errors.append(f"{where}: not of type {schema['type']}")
        return
    if "const" in schema and value != schema["const"]:
        errors.append(f"{where}: not the required value")
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{where}: not one of the allowed values")
    if isinstance(value, str):
        if "pattern" in schema and not _pattern(schema["pattern"]).search(value):
            errors.append(f"{where}: does not match the required form")
        if len(value) < schema.get("minLength", 0):
            errors.append(f"{where}: too short")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            errors.append(f"{where}: too long")
    if _is_type(value, "integer") and value < schema.get("minimum", value):
        errors.append(f"{where}: below the minimum")
    if isinstance(value, list):
        if len(value) < schema.get("minItems", 0):
            errors.append(f"{where}: too few items")
        if "items" in schema:
            for i, item in enumerate(value):
                _validate(item, schema["items"], root, f"{path}[{i}]", errors)
    if isinstance(value, dict):
        if len(value) < schema.get("minProperties", 0):
            errors.append(f"{where}: too few keys")
        for key in schema.get("required", []):
            if key not in value:
                errors.append(f"{where}: missing key {key}")
        props = schema.get("properties", {})
        extra = schema.get("additionalProperties", True)
        for key, item in value.items():
            sub = f"{path}.{key}" if path else key
            if key in props:
                _validate(item, props[key], root, sub, errors)
            elif extra is False:
                errors.append(f"{where}: key {key!r} is not defined")
            elif isinstance(extra, dict):
                _validate(item, extra, root, sub, errors)


def schema_errors(record: dict) -> list[str]:
    errors: list[str] = []
    root = record_schema()
    _validate(record, root, root, "", errors)
    return errors[:MAX_ERRORS]


# --- consistency ----------------------------------------------------------------------------


def consistency_errors(record: dict) -> list[str]:
    """Rules between fields. Assumes the record already matched the schema."""
    e: list[str] = []
    rows = record["rows"]
    out = rows["out"]
    cols = record["columns"]
    names = [c["name"] for c in cols]
    by_name = {c["name"]: c for c in cols}
    kept = [c["name"] for c in cols if c["action"] != "drop"]

    if len(set(names)) != len(names):
        e.append("columns: a column is listed twice")
    if sum(s["rows"] for s in record["sources"]) != rows["in"]:
        e.append("sources: rows do not add up to rows.in")
    for key in ("sources", "outputs"):
        files = [f["name"] for f in record[key]]
        if len(set(files)) != len(files):
            e.append(f"{key}: a file is listed twice")
        for f in files:
            if Path(f).suffix.lower() not in FORMATS:
                e.append(f"{key}: {f} is not a supported table format")
    parquet = any(Path(f["name"]).suffix.lower() == ".parquet" for f in record["outputs"])

    tools = record["tools"]
    if set(tools) - TOOLS:
        e.append("tools: names a tool the producer does not record")
    if "presidio-deident" not in tools or "presidio-evidence" not in tools:
        e.append("tools: presidio-deident and presidio-evidence must be named")
    if ("pyarrow" in tools) != parquet:
        e.append("tools: pyarrow is named if and only if the output is Parquet")

    det = record["detector"]["entities"]
    if not record["detector"]["name"] or not det or len(set(det)) != len(det):
        e.append("detector: needs a name and distinct entity types")

    sup = record["suppression"]
    if len({s["name"] for s in sup}) != len(sup):
        e.append("suppression: a list name is used twice")
    for s in sup:
        if s["column"] not in by_name:
            e.append(f"suppression {s['name']}: column is not in the record")
        if s["rows_matched"] > rows["in"]:
            e.append(f"suppression {s['name']}: matched more rows than were read")
        if s["rows_matched"] > 0 and s["entries"] == 0:
            e.append(f"suppression {s['name']}: rows matched an empty list")
        drop_norm = {"drop-email", "drop-phone"} & set(s["normalise"])
        if (s["format"] == "ca-drop") != bool(drop_norm) or (
            s["format"] == "ca-drop" and len(s["normalise"]) != 1
        ):
            e.append(f"suppression {s['name']}: normalisation does not fit the format")
    matched = [s["rows_matched"] for s in sup]
    if not sup and rows["suppressed"] != 0:
        e.append("rows.suppressed is not zero although no suppression list was applied")
    if sup and not max(matched) <= rows["suppressed"] <= sum(matched):
        e.append("rows.suppressed does not fit the rows matched by the lists")

    pseudonymised = False
    for c in cols:
        n, act = c["name"], c["action"]
        where = f"column {n}"
        if c["changed"] + c["missing"] > out:
            e.append(f"{where}: changed and missing exceed rows.out")
        if act in ("drop", "pseudonymise") and c["changed"] + c["missing"] != out:
            e.append(f"{where}: changed and missing must add up to rows.out")
        if act == "keep" and c["changed"] != 0:
            e.append(f"{where}: a kept column cannot be changed")
        if ("generalise" in c) != (act == "generalise"):
            e.append(f"{where}: generalise parameters belong to action generalise")
        if "generalise" in c:
            g = c["generalise"]
            kinds = [k for k in ("date", "prefix", "bin") if k in g]
            if len(kinds) != 1:
                e.append(f"{where}: generalise needs exactly one of date, prefix or bin")
            elif kinds != ["bin"] and ("bottom" in g or "top" in g):
                e.append(f"{where}: bottom and top apply to bin only")
            elif "bottom" in g and "top" in g and g["top"] <= g["bottom"]:
                e.append(f"{where}: top must be greater than bottom")
        if "normalise" in c and act != "pseudonymise":
            e.append(f"{where}: normalisation applies to pseudonymise only")
        scanned = act == "scrub_text" or (act == "keep" and record["residual_scan"])
        if ("entities" in c) != scanned:
            e.append(f"{where}: entity counts belong to scrubbed or scanned kept columns")
        ent = c.get("entities", {})
        if set(ent) - set(det):
            e.append(f"{where}: counts an entity type the detector does not have")
        if act == "scrub_text" and not (
            (c["changed"] == 0) == (sum(ent.values()) == 0) and c["changed"] <= sum(ent.values())
        ):
            e.append(f"{where}: changed does not fit the entity counts")
        if act == "keep" and sum(ent.values()) > 0 and "justification" not in c:
            e.append(f"{where}: kept column with detected identifiers has no justification")
        pseudonymised = pseudonymised or act == "pseudonymise"
    if ("pseudonyms" in record) != pseudonymised:
        e.append("pseudonyms: block present if and only if a column is pseudonymised")

    if "risk" in record:
        e.extend(_risk_consistency(record["risk"], kept, out))
    return e[:MAX_ERRORS]


def _risk_consistency(risk: dict, kept: list[str], out: int) -> list[str]:
    e = []
    qi = risk["quasi_identifiers"]
    sens = list(risk.get("sensitive", {}))
    if len(set(qi)) != len(qi) or set(qi) & set(sens):
        e.append("risk: quasi-identifiers repeat or overlap the sensitive columns")
    if not set(qi + sens) <= set(kept):
        e.append("risk: names a column that is not in the output")
    if risk["rows"] != out:
        e.append("risk.rows differs from rows.out")
    bands = risk["rows_by_class_size"]
    if set(bands) != {b[0] for b in BANDS}:
        e.append("risk.rows_by_class_size: not the defined size bands")
    elif sum(bands.values()) != risk["rows"]:
        e.append("risk.rows_by_class_size does not add up to risk.rows")
    if risk["unique_rows"] != bands.get("1"):
        e.append("risk.unique_rows differs from the rows in classes of size 1")
    n, k, classes = risk["rows"], risk["min_k"], risk["classes"]
    if n == 0:
        if k or classes:
            e.append("risk: classes on an empty output")
    else:
        if not (k >= 1 and 1 <= classes <= n and k * classes <= n):
            e.append("risk: classes and min_k do not fit the rows")
        band = next((lab for lab, lo, hi in BANDS if lo <= k and (hi is None or k <= hi)), None)
        smallest = next((lab for lab, *_ in BANDS if bands.get(lab)), None)
        if band != smallest:
            e.append("risk.min_k does not fall in the smallest occupied size band")
    if "require_min_k" in risk and k < risk["require_min_k"]:
        e.append("risk.min_k is below risk.require_min_k")
    if ("sensitive" in risk) != ("min_l_cap" in risk) or risk.get("min_l_cap", L_CAP) != L_CAP:
        e.append(f"risk: min_l_cap must be {L_CAP} and present with sensitive columns")
    for s, v in risk.get("sensitive", {}).items():
        lv, one = v["min_l"], v["classes_with_one_value"]
        ok = (lv == 0 and one == 0) if n == 0 else (1 <= lv <= L_CAP and one <= classes)
        if ok and n:
            ok = (one >= 1) if lv == 1 else (one == 0)
        if not ok:
            e.append(f"risk.sensitive {s}: min_l or classes_with_one_value out of range")
    return e


# --- recomputation from the output file -----------------------------------------------------


def _band_ok(label: str, g: dict) -> bool:
    bottom, top, width = g.get("bottom"), g.get("top"), g["bin"]
    if bottom is not None and label == f"<{bottom}":
        return True
    if top is not None and label == f"{top}+":
        return True
    m = _BAND.fullmatch(label)
    if m is None:
        return False
    texts = [x for x in m.groups() if x is not None]
    try:  # int() refuses more than 4,300 digits: such a label is not of the declared form
        ends = [int(x) for x in texts]
    except ValueError:
        return False
    if any(str(n) != x for n, x in zip(ends, texts, strict=True)):
        return False  # the producer writes canonical integers only
    lo = ends[0]
    hi = ends[1] if len(ends) == 2 else lo
    if m.group(2) is not None and hi == lo:
        return False  # the producer writes a one-value band without a dash
    origin = bottom if bottom is not None else 0
    want_hi = lo + width - 1 if top is None else min(lo + width - 1, top - 1)
    return (
        (lo - origin) % width == 0
        and (bottom is None or lo >= bottom)
        and (top is None or lo < top)
        and hi == want_hi
    )


def _generalised_ok(value: object, g: dict) -> bool:
    if not isinstance(value, str):
        return False
    if "date" in g:
        return bool((_YEAR if g["date"] == "year" else _MONTH).fullmatch(value))
    if "prefix" in g:
        return len(value) <= g["prefix"]
    return _band_ok(value, g)


def recompute_errors(record: dict, path: Path) -> list[str]:
    """Compare the record with the output file at ``path`` (the record's only output)."""
    e: list[str] = []
    cols = record["columns"]
    kept = [c for c in cols if c["action"] != "drop"]
    kept_names = [c["name"] for c in kept]
    missing = dict.fromkeys(kept_names, 0)
    nonmissing = dict.fromkeys(kept_names, 0)
    bad_form: set[str] = set()
    risk = record.get("risk")
    acc = (
        RiskAccumulator(risk["quasi_identifiers"], list(risk.get("sensitive", {})))
        if risk
        else None
    )
    seen: dict[str, None] = {}
    n = 0
    if path.suffix.lower() == ".parquet":
        _pyarrow()  # a missing extra is "could not run" (exit 2), not a failed check
    try:
        with open_table(path, strip_bom=False, field_limit=CSV_FIELD_LIMIT) as table:
            header = table.columns
            for row in table.rows:
                n += 1
                for key in row:
                    seen.setdefault(key, None)
                for c in kept:
                    name = c["name"]
                    value = row.get(name)
                    if is_missing(value):
                        missing[name] += 1
                        continue
                    nonmissing[name] += 1
                    if c["action"] == "pseudonymise" and not (
                        isinstance(value, str) and _PSEUDONYM.fullmatch(value)
                    ):
                        bad_form.add(name)
                    if c["action"] == "generalise" and not _generalised_ok(value, c["generalise"]):
                        bad_form.add(name)
                if acc is not None:
                    acc.add(row)
    except DeidentError as exc:
        return [f"not readable as a table: {exc}"]

    # With every column dropped, CSV and Parquet files carry no readable rows; the row count is
    # then bound by the file's hash and check 13 only.
    if kept_names and n != record["outputs"][0]["rows"]:
        e.append(f"the file has {n} rows, the record lists {record['outputs'][0]['rows']}")
    columns = header if header is not None else list(seen)
    if header is not None and columns != kept_names:
        e.append("the file's columns are not the record's kept columns in order")
    if header is None and not set(columns) <= set(kept_names):
        e.append("the file has a column the record does not keep")
    for c in kept:
        name = c["name"]
        if missing[name] != c["missing"]:
            e.append(f"column {name}: missing count differs from the file")
        if c["action"] == "pseudonymise" and c["changed"] != nonmissing[name]:
            e.append(f"column {name}: changed differs from the pseudonymised values in the file")
        if c["changed"] > nonmissing[name]:
            e.append(f"column {name}: changed exceeds the non-missing values in the file")
        if name in bad_form:
            e.append(f"column {name}: a value does not have the declared form")
    if acc is not None:
        got = acc.report()
        want = {k: v for k, v in risk.items() if k != "require_min_k"}
        if got != want:
            diff = sorted(k for k in set(got) | set(want) if got.get(k) != want.get(k))
            e.append(f"risk report differs from the file in: {', '.join(diff)}")
    return e[:MAX_ERRORS]
