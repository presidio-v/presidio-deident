# ADR-0012: Recipient verification and the closed record (amends ADR-0009)

**Status:** Accepted (2026-12-06).

## Context

Three gaps in the 0.7 verifier came out of mutation testing and outside review.

1. **The record's key set is open.** `verify` does not apply `schemas/dataset-release.v1.json`.
   A record that the trusted key signed verifies with keys the format does not define, at the
   root or in any nested object, and with values of the wrong type or outside the allowed set.
   Of 413 structural edits of a record that were each signed again with the trusted key, 337
   verified under 0.7.1.
2. **The verifier does not know whom it verifies for.** It checks that `dataset_id` and
   `recipient` are identifiers, never that they are the ones the reader expects. A complete,
   validly signed release of another dataset, or for another recipient, verifies.
3. **Nothing the recipient holds is compared with what the record states about it.** The output
   file is hashed, but its rows, columns, missing values, the form of pseudonyms and generalised
   values, and the risk report are taken on trust, although each follows from the file.

ADR-0009 froze check outcomes ("no check gets stricter for existing records") and allowed new
optional keys under `@1`. Closing the record conflicts with both.

## Decision

1. **Two checks are appended and always run**, after the sixteen of 0.7:
   - `record matches the dataset-release@1 schema`: the record against the published schema,
     closed at every level (types, patterns, enumerations, required keys, no undefined keys).
     A small interpreter for the keywords the schema uses (`contract.py`); no JSON Schema
     library at run time. A test compares it with `jsonschema` on over a thousand mutated
     records.
   - `record fields are consistent`: rules between fields that every record `deident run`
     writes obeys (listed in `docs/SPEC.md` §4.1), for example that a dropped or pseudonymised
     column's `changed + missing` equals `rows.out`, that the suppressed rows lie between the
     largest and the summed `rows_matched`, and that the risk report's bands add up to its rows.
2. **Three checks are appended and run only on request**, so that a check is never reported as
   passed when nothing was compared:
   - `record names the expected dataset` (`--expect-dataset ID`),
   - `record names the expected recipient` (`--expect-recipient ID`),
   - `record agrees with the output file` (`--recompute`): rows, columns and their order, missing
     counts, the number and form of pseudonyms, the form of generalised values under the
     declared parameters, and the whole risk report, recomputed from the file. It runs only if
     every earlier check passed, so it never repeats another check's failure.
   When any of them is not requested, `verify` prints a `note` line, and `--json` carries
   `expected` and `recomputed`, so that "verified" cannot be read as "verified for me" or
   "checked against the data".
3. **Recipient verification** is defined in `docs/SPEC.md` as `verify` with both expectations
   and `--recompute`. It is the procedure we document for a recipient. The values come from the
   licence or order, through the channel that delivers the trust store.
4. **ADR-0009 is amended in two places.**
   - *Record format:* "New optional keys allowed" is struck. `@1` is closed; a new key is `@2`.
   - *Check outcomes:* appended checks may reject a record that an earlier verifier accepted,
     but only one that no version of `deident run` writes (hand-made or third-party records).
     Every record the producer writes passes them; the tests show this for all three file
     formats, the committed sample release and the vectors. One exception under `--recompute`:
     a Parquet file with sub-microsecond timestamps, written where pandas was installed, is
     reported as unrepresentable by a verifier without pandas.
5. **Not made mandatory.** A required `--expect-*` would change the meaning of the frozen
   `verify` and `history` command lines and break existing scripts, and it has no value for a
   party that checks integrity only (an archive, a mirror). The notes, the JSON keys and the
   documented recipient procedure carry the requirement instead.

## Consequences

- Four negative vectors and two positive ones are appended (`vectors/expectations.json`), with
  an optional `options` key per vector.
- What remains declared after recipient verification is stated in `docs/SPEC.md` §4.3: the
  rights, the suppression lists' dates and contents, the source and policy hashes (commitments
  the releaser can open later), the detector and its counts, the tool versions, the generalised
  and scrubbed `changed` counts, and the release time.
- The consistency rules bind every future `@1` producer, ours or another: a new tool name in
  `tools`, a new table format or a second output file is `@2`.
- A check that cannot be evaluated because an earlier one failed is handled in two ways, both
  fail-closed. `record fields are consistent` always runs and is reported as failed ("not
  checked") when the schema check failed. `record agrees with the output file` runs only when
  every earlier check passed and is otherwise not reported. A tool that counts which checks
  rejected a release should attribute it to the first failing check.
- `SEMVER.md` is updated to match: "a record the producer wrote keeps verifying".
- Recomputation reads the whole file, so it costs what parsing costs, not what hashing costs.
  Parquet needs the `parquet` extra.
- `history` takes the same three options and applies them to every release.
