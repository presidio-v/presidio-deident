# `dataset-release@1`: the release record and how to verify it

Status: the current format from the first public release. A later `@2` may supersede it;
`@1` records keep verifying. Compatibility rules: [`SEMVER.md`](../SEMVER.md).
Machine-readable schema: [`schemas/dataset-release.v1.json`](../schemas/dataset-release.v1.json).
A worked, signed example: [`examples/sample-release/`](../examples/sample-release/) with the trust
store [`examples/sample-trust.json`](../examples/sample-trust.json).

Test vectors (releases that must verify and releases that must fail, with the checks that
must fail) ship in the package under `presidio_deident/vectors/`.

This document is enough to write an independent verifier. `deident verify` is the reference
implementation (`src/presidio_deident/verify.py`).

## 1. What a release is

A release is one directory:

| File | What it is |
|---|---|
| the data file(s) | the released dataset, for example `tickets.csv` |
| `release.json` | the **record**: plain JSON, counts and hashes, never cell values |
| `release.evidence.json` | an `evidence-ref@3` envelope from [presidio-evidence](https://github.com/presidio-v/presidio-evidence) that signs the record |

The record documents what was done to the data. It does not state that the result is
anonymous, compliant or fit for a purpose. See [`THREAT-MODEL.md`](THREAT-MODEL.md).

## 2. The record

A JSON object. Required keys (the schema allows no others):

| Key | Type | Meaning |
|---|---|---|
| `schema` | string | exactly `presidio-deident/dataset-release@1` |
| `release_id` | string | `"<dataset_id>@<released_at>"` |
| `dataset_id` | identifier | the releaser's name for the dataset |
| `recipient` | identifier | who the release is for |
| `signer` | identifier | the signer id in the buyer's trust store |
| `released_at` | timestamp | `YYYY-MM-DDTHH:MM:SSZ`, UTC |
| `policy_sha256` | hex64 | SHA-256 of the policy file's bytes (the releaser keeps the file) |
| `sources` | list | each input file: `name`, `sha256`, `bytes`, `rows` |
| `outputs` | list | each released file: `name`, `sha256`, `bytes`, `rows` |
| `rows` | object | `in`, `suppressed`, `out` (integers) |
| `columns` | list | per input column: `name`, `action`, `changed`, `missing`; `justification` where the policy gives one; `entities` (counts by PII type) for `scrub_text`, and for `keep` when `residual_scan` is true; `normalise` / `generalise` where used |
| `suppression` | list | per list: `name`, `column`, `format`, `normalise`, `as_of`, `sha256` of the list file, `entries`, `rows_matched` |
| `detector` | object | `name` (`presidio-regex-pii/2` since 0.7.1; `/1` in earlier records) and the `entities` it looks for |
| `residual_scan` | bool | whether kept columns were scanned for PII |
| `rights` | list | `source`, `basis`, `reference`, as declared by the releaser |
| `tools` | object | versions of `presidio-deident`, `presidio-evidence` (and `pyarrow` for Parquet) |

Optional: `pseudonyms` (present when a column is pseudonymised: `scheme`
`hmac-sha256-128/v1` and `domain`, never the key), `parents` (list of record hashes of earlier releases of the same dataset to the same
recipient, present only when non-empty) and `risk`: `quasi_identifiers`, `rows`, `classes`,
`min_k`, `unique_rows`, `rows_by_class_size`, optionally `require_min_k`, and for sensitive
columns `sensitive.<column>.min_l` and `.classes_with_one_value` with the cap `min_l_cap`.

*Identifier*: `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`. *hex64*: 64 lowercase hex characters.
All numbers are integers; the record contains no floats.

### Record hash

`record_hash = SHA-256( canonical(record) )`, lowercase hex, where `canonical` is
presidio-evidence's canonical JSON: keys sorted, separators `,` and `:`, UTF-8 without ASCII
escaping, floats and NaN refused. A release's `parents` and a Croissant file refer to it by this
hash.

## 3. The envelope

`release.evidence.json` is an `evidence-ref@3` envelope with exactly these keys:

```json
{
  "schema": "presidio-hardened/evidence-ref@3",
  "source": "presidio-deident",
  "source_version": "<tools.presidio-deident>",
  "generated_at": "<released_at>",
  "evidence": [ {
    "content_hash": "<record_hash>",
    "framework": "dataset-release",
    "item_id": "<dataset_id>",
    "signer": "<signer>",
    "ledger_ref": "release.json",
    "claimed_at": "<released_at>",
    "source": "presidio-deident",
    "source_version": "<tools.presidio-deident>",
    "signature": "<hex Ed25519 signature>"
  } ]
}
```

The signature is Ed25519 over presidio-evidence's `@3` message,
`canonical({assurance_tier, content_hash, framework, item_id, signer})`, with
`assurance_tier = "attested"` when absent (presidio-evidence ADR-0004). **Only those fields are
signed.** `claimed_at`, `source`, `source_version`, `ledger_ref` and `generated_at` are not, so a
verifier must require them to repeat the signed record (check 12 below).

## 4. Verification

Inputs: the release directory and a trust store (`{signer: {"alg": "ed25519", "public_key":
hex or [hex, ...]}}`, presidio-evidence `trust-store@1`; `deident keygen` writes Ed25519
entries, and presidio-evidence also accepts `hmac-sha256` entries).

Since 0.8.0 (ADR-0012) `deident verify` also validates the record against the JSON Schema,
closed at every level, and checks the rules between fields in §4.1. Every check below must
pass; any failure means the release does not verify. The check names are the strings `deident verify`
prints and are stable (see `SEMVER.md`).

| # | Check | Passes when |
|---|---|---|
| 1 | `record schema` | `schema` is `presidio-deident/dataset-release@1` |
| 2–4 | `record dataset_id / recipient / signer is an identifier` | each matches the identifier pattern |
| 5 | `record released_at is a UTC timestamp` | matches `YYYY-MM-DDTHH:MM:SSZ` |
| 6 | `exactly one signed ref` | the envelope parses and holds exactly one ref |
| 7 | `signature (evidence-ref@3, trusted signer)` | the ref is `@3` for framework `dataset-release`, its signer is in the trust store, and one of its keys verifies the signature |
| 8 | `ref signs this record` | `content_hash` equals the record hash |
| 9 | `ref names this dataset` | `item_id` equals `dataset_id` |
| 10 | `ref signer is the record signer` | `signer` matches |
| 11 | `ref points at release.json` | `ledger_ref` is `release.json` |
| 12 | `unsigned envelope fields match the record` | `claimed_at` and `generated_at` equal `released_at`; both `source` fields are `presidio-deident`; both `source_version` fields equal `tools.presidio-deident`; the envelope and the ref have exactly the keys shown in section 3 |
| 13 | `row counts add up` | `in = suppressed + out`, and the outputs' `rows` sum to `out` |
| 14 | `parents are record hashes` | `parents`, if present, is a non-empty list of hex64 |
| 15 | `release id names the dataset and time` | `release_id` is `dataset_id@released_at` |
| 16 | `record lists output files` | `outputs` is a non-empty list |
| 17 | `record matches the dataset-release@1 schema` | the record is valid under `schemas/dataset-release.v1.json`: no undefined key at any level, every type, pattern and enumeration as defined (0.8.0) |
| 18 | `record fields are consistent` | the rules of §4.1 hold (0.8.0) |
| 19 | `record names the expected dataset` | only with `--expect-dataset ID`: `dataset_id` equals `ID` (0.8.0) |
| 20 | `record names the expected recipient` | only with `--expect-recipient ID`: `recipient` equals `ID` (0.8.0) |
| 21 | `record agrees with the output file` | only with `--recompute`: the record agrees with the output file as in §4.2 (0.8.0) |
| per file | `output file name is plain`, `<f> listed once`, `<f> present`, `<f> sha256`, `<f> size` | a plain name (no path, not a release file), listed once, a regular file (not a symlink) in the directory, whose SHA-256 and byte size match |

Checks that stop verification early, each a failure: `release files readable` (the record or
envelope cannot be read or is not a bounded JSON object), `record canonical` (the record
cannot be canonically encoded, for example it holds a float), `envelope well-formed`, and
`<f> readable` for a listed file that cannot be read.

Files in the directory that the record does not list are reported, not failed.

A second opinion without deident: `presidio-evidence verify --trust trust.json
--require-subject-binding dataset-release release.evidence.json` checks the signature (checks
6–7) with presidio-evidence alone. It does not check the record or the files.

### 4.1 Rules between fields (check 18)

Every record `deident run` writes obeys them.

- Column names are distinct; `sources[].rows` sum to `rows.in`; file names are distinct per list
  and have a supported extension; `tools` names `presidio-deident` and `presidio-evidence`, and
  `pyarrow` if and only if the output is Parquet, and nothing else; the detector has a name and
  distinct entity types.
- Suppression: list names are distinct; each list's `column` is a column of the record;
  `rows_matched <= rows.in`; format `ca-drop` if and only if the normalisation is exactly one of
  `drop-email`, `drop-phone`; with no list `rows.suppressed = 0`, otherwise
  `max(rows_matched) <= rows.suppressed <= sum(rows_matched)`.
- Columns: `changed + missing <= rows.out`, with equality for `drop` and `pseudonymise`;
  `changed = 0` for `keep`; `generalise` parameters exactly on `generalise` columns, with
  exactly one of `date`, `prefix`, `bin`, `bottom`/`top` only with `bin`, and `top > bottom`;
  `normalise` only on `pseudonymise` and without the DROP steps; `entities` exactly on
  `scrub_text` columns and, when `residual_scan` is true, on `keep` columns, naming only the
  detector's types; for `scrub_text`, `changed <= sum(entities)` and `changed = 0` if and only
  if no entity was counted; a kept column with counted entities has a `justification`.
- `pseudonyms` is present if and only if a column is pseudonymised.
- Risk: quasi-identifiers are distinct, disjoint from the sensitive columns, and with them are
  columns kept in the output; `risk.rows = rows.out`; `rows_by_class_size` has exactly the bands
  `1, 2, 3-4, 5-9, 10-99, 100+`, which sum to `risk.rows`; `unique_rows` equals band `1`; on a
  non-empty output `1 <= min_k`, `1 <= classes <= rows`, `min_k * classes <= rows`, and `min_k`
  lies in the smallest occupied band; `min_k >= require_min_k` when present; `min_l_cap` is 10
  and present if and only if sensitive columns are; each `min_l` is between 1 and 10 (0 on an
  empty output) and `classes_with_one_value <= classes`.

### 4.2 Recomputation from the output file (check 21)

It runs only when every earlier check has passed; otherwise it is not reported, `recomputed` is
`false`, and the release has already failed. The record must list exactly one output file. The
file is read with the producer's readers and compared:

- its number of rows equals `outputs[0].rows`, unless every column was dropped (a CSV or Parquet
  file then has no readable rows, and the row count is declared);
- its columns (CSV header, Parquet schema) equal the record's non-dropped columns in order; for
  JSONL, every key is a non-dropped column;
- for every non-dropped column, the number of missing values (empty, `null` or, in JSONL, an
  absent key) equals `missing`, and `changed` does not exceed the non-missing values;
- for `pseudonymise`, `changed` equals the non-missing values and each is 32 lower-case
  hexadecimal characters;
- for `generalise`, each non-missing value has the form the parameters produce: `YYYY` or
  `YYYY-MM`; at most `prefix` characters; a band label `lo-hi` (or `lo` for a one-value band) of
  the declared width from the origin (`bottom`, else 0), or `<bottom`, or `top+`;
- if `risk` is present, the whole report, recomputed over the file's rows with the record's
  quasi-identifiers and sensitive columns, equals the record's (except `require_min_k`). A
  row's class is the tuple of its quasi-identifier values, each encoded as compact JSON as the
  reader returns it (strings for CSV; JSON scalars for JSONL, where an absent key is `null`;
  Parquet values, with dates and timestamps as their Python `str()`); a missing value is a
  value of its own. `classes` is the number of distinct tuples, `min_k` the smallest class
  size, `rows_by_class_size` the number of rows in classes of each size band, and
  `unique_rows` band `1`. For each sensitive column, at most 10 distinct values are tracked
  per class (`min_l_cap`); `min_l` is the smallest number of distinct values in a class, and
  `classes_with_one_value` the number of classes with exactly one.

The file is read as UTF-8 without removing a byte-order mark (a column name may begin with
U+FEFF), with a CSV field limit of 4 MiB. A Parquet file whose values Python cannot represent
(for example nanosecond timestamps with a sub-microsecond part, read without pandas) fails
this check.

### 4.3 What remains declared

Recipient verification is `deident verify --expect-dataset D --expect-recipient R --recompute`.
Every leaf of the record falls into one of four classes: **verified** (checks 1-18: form,
signature binding, identity, file hashes and sizes, row arithmetic, consistency), **recomputed**
(check 21), **committed** (a hash of a file the recipient does not hold) and **declared**. The
declared and committed fields are exactly these; every other field is verified or recomputed.
Declared, signed but not checked:

- `rights` (all of it); `released_at` as a fact (its form is verified; its truth is the
  releaser's clock); `residual_scan`; `tools` versions; `detector.name` and
  `detector.entities`;
- `sources[].name`, `sources[].bytes`, and `sources[].rows` beyond `sum = rows.in`; `rows.in`
  and `rows.suppressed` beyond the rules of §4.1; `outputs[0].rows` when every column was
  dropped;
- per suppression list: `name`, `column`, `format`, `normalise`, `as_of`, `entries`, and
  `rows_matched` beyond the rules of §4.1;
- per column: the name and the presence of a dropped column, and how its `changed + missing`
  splits (only the sum is verified); the action beyond what the file's form shows (`keep`
  against `scrub_text`, and `keep` against `pseudonymise` or `generalise` when the values happen
  to have that form); the `generalise` parameters beyond the bound the values satisfy (a larger
  `prefix`, a `top` or `bottom` no value reaches, parameters on an all-missing column); `normalise`; `justification`; `entities`
  (counts of detected identifiers, kept or redacted); `changed` of `generalise` and
  `scrub_text` columns beyond the bounds of §4.1 and §4.2;
- `pseudonyms.scheme` and `pseudonyms.domain` (the form of a pseudonym is recomputed, not that
  it is a keyed HMAC under that domain's key);
- `risk.quasi_identifiers` and the sensitive column names as a choice (that they are output
  columns is verified), `risk.require_min_k` as a gate that was run (that `min_k` meets it is
  verified), and the presence of `risk` at all;
- `parents` as a fact about earlier releases (their form is verified; `history` verifies the
  chain when the earlier releases are given);
- `dataset_id` and `recipient` without the expectations (their form is verified).

Committed: `sources[].sha256`, `suppression[].sha256` and `policy_sha256`. The recipient cannot
check them, but anyone to whom the releaser later discloses the file can.

### A chain of releases

`deident history DIR...` verifies re-releases of one dataset to one recipient (for example
after each deletion cycle): every release verifies on its own; all share `dataset_id` and
`recipient`; there is exactly one release without `parents`; every parent is the record hash
of a release in the set and was released earlier.
`--expect-dataset`, `--expect-recipient` and `--recompute` apply to every release in the set.

## 5. `deident verify --json`

Result format `presidio-deident/verify-result@1`:

```json
{
  "result": "presidio-deident/verify-result@1",
  "ok": true,
  "schema": "presidio-deident/dataset-release@1",
  "release_id": "tickets-2026@2026-11-08T00:00:00Z",
  "record_hash": "<hex64>",
  "checks": [ { "check": "record schema", "ok": true, "detail": "..." } ],
  "extra_files": [],
  "expected": { "dataset_id": null, "recipient": null },
  "recomputed": false,
  "verifier": { "presidio-deident": "0.8.0", "presidio-evidence": "0.5.1" }
}
```

`expected` and `recomputed` (0.8.0) state what was compared beyond signature and hashes: a
`null` expectation was not compared. `schema` and `release_id` are `null` unless `ok` is true; `record_hash` is `null` when the
record cannot be read or canonically encoded. Exit codes for every command: `0`
verified or done, `1` verification failed, `2` the command could not run (bad arguments,
unreadable trust store, a policy error).

## 6. Pointing to a release from dataset metadata

`deident croissant` writes a minimal [Croissant](https://mlcommons.org/croissant/) file whose
`identifier` is `dataset-release:sha256:<record_hash>`. In a Hugging Face dataset card, the same
identifier can go in the front matter:

```yaml
dataset_release:
  record: dataset-release:sha256:<record_hash>
  verify: pip install presidio-deident && deident verify <dir> --trust trust.json
```
