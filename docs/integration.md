# Running the vectors in your test suite

This guide is for writing the adapter that runs spiffe-conformance cases against a SPIFFE implementation, in any language and test framework. It applies to corpus `v0.2.0` and manifest `format_version` 1.

The adapter does four things: it checks the vendored manifest, decides how to treat each case, runs the cases it can, and fails CI only when results change against a list you keep. The [adapter outline](#adapter-outline) at the end puts these together.

## Pin a tag

Corpus versions are git tags, `vMAJOR.MINOR.PATCH`. There are no packages or GitHub Releases. Take the manifests from a tag; `main` isn't a stable reference and can change at any time.

Vendor the manifests you use into your test resources, together with the tag they came from, and read them from there. Don't fetch them at test time. The [quick start](../README.md#quick-start) has the commands to fetch and check a manifest.

If your repository converts line endings, exclude the vendored manifests from it, for example with `spiffe-id.json -text` in `.gitattributes`. The digest check below fails on a converted copy.

## Verify the vendored manifest

Before running any case, the adapter asserts two things in its own language, and fails the run if either doesn't hold:

- the SHA-256 of the manifest file's bytes equals its digest in `vectors/SHA256SUMS` at your tag;
- `format_version` is `1`.

Copy the digest from `SHA256SUMS` at your tag into the adapter. Only the shell check below needs the file, so vendoring it is optional.

The digest check protects against a copy that drifted from the tag: edited, re-encoded, taken from another tag or another file. It doesn't establish where the copy came from, because `SHA256SUMS` comes from the same place. What you trust is the tag you fetched from on GitHub; the digest keeps your copy equal to it.

To check a copy from a shell, run this in the directory that holds the manifest and `SHA256SUMS`. It fails when either file is missing, when `SHA256SUMS` has no line for the manifest and when the digest doesn't match, with GNU coreutils and on macOS, and it doesn't rely on `pipefail`. Where `sha256sum` isn't available, `shasum -a 256 -c -` works the same way.

```bash
sum=$(grep -E '^[0-9a-f]{64}  spiffe-id\.json$' SHA256SUMS) && printf '%s\n' "$sum" | sha256sum -c -
```

## Version identifiers

| Identifier | Where it lives | What it tells you |
| --- | --- | --- |
| Corpus version | The git tag, such as `v0.2.0` | Which cases and expectations you run. Record it next to the vendored files and in your reports. |
| Format version | `format_version` in each manifest | How to read the file. The adapter asserts it. |
| Specification revision | `spec.commit` and `spec.document_blob` in each manifest | Which text of the specification the clauses quote. |

## Read the manifest

[`schema/vectors.schema.json`](../schema/vectors.schema.json) is the machine-readable contract for `format_version` 1, including what each operation's `value` contains. This section says what each field means to an adapter. Parse the manifest with a JSON parser: it is ASCII and writes non-ASCII characters as `\u` escapes.

Top level:

- `operations`: the operations the cases use, each with a description of its input and its `value`.
- `error_categories`: names for the rules a rejected input breaks, each with the clause that states the rule.
- `spec`: the pinned specification document. In `rule`, `note` and `ambiguity` text, a section number without a document name, such as `§2.1`, is a section of that document. RFC 3986 sections are written as such.
- `cases`: the vectors, in no meaningful order.

Operations in the `spiffe-id` group:

| Operation | Input | `value` on accept |
| --- | --- | --- |
| `parse_id` | a SPIFFE ID candidate | `trust_domain` and `path`: the authority and path components exactly as they appear in the input. `path` starts with `/`, or is `""` when the ID has no path. |
| `parse_trust_domain` | a trust domain name candidate | `trust_domain`: the input exactly as given. |

Case fields:

- `id`: stable for the life of the case, and never reused.
- `operation` and `input`: what to run. `input` is a JSON string. Every input is valid Unicode, and some contain non-ASCII characters, spaces, a newline or nothing at all. Pass it to the implementation as the string, or as its UTF-8 bytes if that's what the API takes.
- `input_bytes`: the UTF-8 length of `input`, given where the length is what the case tests. It is informative; you don't need to check it.
- `expected`: `accept` or `reject` for a scored case, `null` for an unscored one.
- `value`: present when `expected` is `accept`; what the operation must return.
- `error_category`: present when `expected` is `reject`; the rules the input breaks. It is informative. The specification defines no error kinds, so never compare it with your implementation's errors.
- `basis`: the keyword (MUST, SHOULD or MAY, as `mandatory`, `recommended` or `optional`) of the requirement the case concerns. SPIFFE-ID doesn't incorporate BCP 14 (RFC 2119 and RFC 8174), so the keywords are read in their usual sense. `basis` doesn't change how a case is run or classified.
- `clauses`: verbatim quotes from the pinned document, each with its section.
- `rule`: a short summary of what the case tests.
- `note`: context for reading or running the case. It never changes the expected outcome.
- `ambiguity`: present when `expected` is `null`; why the text doesn't settle the outcome.
- `retired`: present when the case was withdrawn, with the reason.

Pass every input to the implementation unmodified. Don't trim it, normalize its case or Unicode form, decode percent-encoding or repair it in any way. Several cases exist to catch exactly that.

## Classify each case

Every case ends up in exactly one class. Apply these rules in order and stop at the first that matches:

1. The case has `retired`: skip it. It isn't counted anywhere.
2. Your adapter doesn't declare the case's operation: the case is **unsupported**. Don't run it.
3. `expected` is `null`: the case is **unscored**. Don't run it.
4. Otherwise, run it. The case is scored, and the result is one of:
   - **passed**: the outcome matches `expected`, as defined in [Outcomes](#outcomes);
   - **known failure**: it doesn't match, and your [known-failure list](#known-failures) has the case with the same observed outcome;
   - **unexpected failure**: it doesn't match, and the case isn't on the list or is listed with a different outcome.

Declare the operations your adapter runs as an explicit list in the adapter, not by detecting what the implementation offers at run time. A declared operation that stops working then fails CI instead of quietly turning its cases into unsupported ones. Every declared operation must be a key of the manifest's `operations`; check that before running anything, so a misspelled name can't turn every case into an unsupported one.

For example, V-SID-110 runs `parse_trust_domain` on `Example.org` with `expected: null`. An adapter that declares `parse_trust_domain` classifies it as unscored, by rule 3. An adapter that declares only `parse_id` classifies it as unsupported, by rule 2, along with the six scored `parse_trust_domain` cases, V-SID-100 to V-SID-105. Neither adapter runs it.

## Outcomes

Running a case calls the implementation's operation once, and gives one observed outcome:

- **accepted**: the operation succeeded. Build `value` from what it returned.
- **rejected**: the implementation's documented result for invalid input: an error value, a specific exception type or a status code. Nothing else is a rejection.
- **error**: anything else that happens inside the implementation's operation: a crash, a panic, an undocumented or unrelated exception, or a timeout. It is never a rejection.

A failure outside the implementation's operation isn't an outcome of the case. An adapter defect (for example, an exception while building `value` or reading the manifest) or a test-infrastructure failure fails the run, and it can't be a known failure. Keep the implementation call apart from the rest of the adapter, so only what that call does can become `error`.

A case expecting `reject` passes only when the outcome is rejected. A case expecting `accept` passes only when the outcome is accepted and `value` equals the case's `value` key for key: the same keys, none missing and none extra, and exactly equal strings, with no case folding or normalization.

When a scored case doesn't pass, its failure is one of these portable outcomes, which the known-failure list uses:

| Expected | Observed | Failure outcome |
| --- | --- | --- |
| `reject` | accepted | `accepted` |
| `accept` | rejected | `rejected` |
| `accept` | accepted, different `value` | `wrong value` |
| either | error | `error` |

Run each implementation call under your test framework's timeout, so a call that hangs ends as an error.

## Known failures

Keep a known-failure list next to the adapter, in whatever format suits your test suite. Each entry has:

- the case ID;
- the failure outcome: `accepted`, `rejected`, `wrong value` or `error`;
- a link to a public issue that tracks it, usually in your own project.

Don't put exception types, error messages or other implementation details in the list. A listed case that fails with a different outcome than the one listed is an unexpected failure.

## What fails CI

The adapter fails the test run when any of these is true:

- the vendored manifest fails [verification](#verify-the-vendored-manifest): its digest doesn't match, or `format_version` isn't `1`. The run stops before any case runs;
- a declared operation isn't a key of the manifest's `operations`. The run stops before any case runs;
- the run executes no scored case;
- the adapter or the test infrastructure fails, rather than the implementation: see [Outcomes](#outcomes);
- a scored case is an unexpected failure;
- a listed known failure now passes: remove it from the list;
- a listed ID isn't a live scored case of a declared operation: it matches no case, or a retired case, an unscored case or a case whose operation you don't declare. Remove or update the entry;
- a declared operation is unavailable: every scored case of that operation ended in `error`. This holds whether or not those cases are on the known-failure list, so listing errors can't hide a lost operation.

Nothing else fails CI. A green run means nothing changed against your known-failure list and your declared operations; it doesn't mean that every scored case passes.

## Report results

If the run failed because of an adapter defect or a test-infrastructure failure (see [Outcomes](#outcomes)), it has no valid counts: report it as failed and don't report counts, even when your framework runs one test per case and continues after the failed test. Otherwise, report results against the corpus version and the operations you declare, with these counts. Every case that isn't retired is in exactly one of them:

- **passed**, **known failures** and **unexpected failures**: scored cases of declared operations, by result. Together they are the scored cases run, the denominator for "passed".
- **unscored**: cases of declared operations with `expected: null`.
- **unsupported**: cases of operations you don't declare, scored or not. Also say how many of them are scored, since those are expectations your results don't cover.

For example, for `v0.2.0` with both operations declared, and with only `parse_id` declared:

```text
spiffe-conformance v0.2.0 spiffe-id, operations parse_id and parse_trust_domain: 53 of 55 scored cases passed (2 known failures, 0 unexpected failures); 4 unscored; 0 unsupported
spiffe-conformance v0.2.0 spiffe-id, operation parse_id: 47 of 49 scored cases passed (2 known failures, 0 unexpected failures); 3 unscored; 7 unsupported, 6 of them scored
```

The counts describe what you ran. They aren't a verdict on the implementation: passing every scored case doesn't establish compliance with the SPIFFE specifications, which this corpus covers only in part, and an unsupported operation isn't noncompliance, since the specifications don't require a standalone operation for each one here. Report CI status separately from the counts.

## Disputed expectations

If you believe a scored expectation is wrong, open an issue on this repository with the case ID and the clause that supports your reading. Until it is decided, the case counts like any other.

When the maintainer confirms an error, the issue gets the `erratum` label and stays open until a tag corrects the case. Meanwhile you can list the case as a known failure, citing that issue. Check the [open errata](https://github.com/maxlambrecht/spiffe-conformance/issues?q=is%3Aissue+is%3Aopen+label%3Aerratum) when you add a known failure.

The correction keeps the case ID and ships in a tag chosen by the [versioning rules](#versioning). Its CHANGELOG line names the case, the old and new expectation, and the clause.

## Upgrade to a new tag

1. Read the [CHANGELOG](../CHANGELOG.md) entries between your tag and the new one.
2. Vendor the manifests from the new tag, check them as in [Verify the vendored manifest](#verify-the-vendored-manifest), and update the expected digest in the adapter. If `format_version` changed, update the adapter for the new format first.
3. Reconcile the known-failure list with the new manifest: remove or update the entries that no longer match a case you run, as in [What fails CI](#what-fails-ci), and review entries for cases whose expectation or `value` the CHANGELOG says changed.
4. Run the adapter, then update the list: remove cases that now pass, and add new failures with their issues.

[Versioning](#versioning) says what each kind of tag can change in your results.

## Versioning

Tags are the only release mechanism. Documentation-only changes get no tag, so the documentation on `main` can be newer than the latest tag. These rules apply from `v0.1.0`, and the first MAJOR change is `v1.0.0`.

| Level | What it can change | Effect on your results |
| --- | --- | --- |
| PATCH | Compatible manifest corrections that preserve scoring. | None in your scored results or CI status, with an unchanged adapter and known-failure list. Prose, clauses, error categories and other informative fields may change. |
| MINOR | Additional scored cases, including previously unscored cases becoming scored. | New scored cases may fail. Results of existing scored cases don't change. |
| MAJOR | Changes to existing scored expectations, expected values or normative basis, retirement of scored cases, or incompatible format changes. | Anything: an expectation or `value` you met may change, a scored case may be retired, and the manifest format may change. |

A move of a manifest's specification pin that leaves every cited clause unchanged is a PATCH. Otherwise, the rules above apply to the cases whose cited text changed.

## Adapter outline

A pseudocode fragment of the rules above, for an adapter that declares only `parse_id`. `sdk.parse_spiffe_id` and `sdk.InvalidSpiffeIdError` stand for your implementation's parser and its documented invalid-input error. The fragment leaves out how your framework reports one test per case and applies its timeout; a timeout of the implementation call must end as `error`. `require` fails the whole run at once; entries in `regressions` fail it after the report.

```text
CORPUS     = "v0.2.0"
MANIFEST   = "testdata/spiffe-conformance/spiffe-id.json"     # vendored from CORPUS
SHA256     = "<digest of spiffe-id.json in vectors/SHA256SUMS at CORPUS>"
OPERATIONS = { "parse_id": run_parse_id }                    # declared operations
KNOWN_FAILURES = {
    "V-SID-062": { outcome: "accepted", issue: "https://github.com/<owner>/<repo>/issues/<n>" },
}

function run_parse_id(input):
    try:
        id = sdk.parse_spiffe_id(input)                      # the only implementation call; input exactly as given
    catch sdk.InvalidSpiffeIdError:                          # documented invalid-input result only
        return { outcome: "rejected" }
    catch anything:                                          # any other exception, panic or timeout in the call
        return { outcome: "error" }
    # Outside the try: an exception here is an adapter defect and fails the run.
    return { outcome: "accepted",
             value: { "trust_domain": id.trust_domain_name, "path": id.path } }

function observe(case):
    return OPERATIONS[case.operation](case.input)            # under the framework's timeout; doesn't catch

function failure(case, observed):                            # none if the case passed
    if case.expected == "reject":
        return none if observed.outcome == "rejected" else observed.outcome
    if observed.outcome != "accepted":
        return observed.outcome                              # "rejected" or "error"
    return none if observed.value == case.value else "wrong value"   # same keys, exact strings

bytes = read_file_bytes(MANIFEST)
require sha256_hex(bytes) == SHA256
manifest = parse_json(bytes)
require manifest.format_version == 1
for op in OPERATIONS:
    require op in manifest.operations

live = { case.id: case for case in manifest.cases if "retired" not in case }
regressions = []
for id in KNOWN_FAILURES:
    if id not in live or live[id].expected == null or live[id].operation not in OPERATIONS:
        regressions.append(id + " is listed but isn't a live scored case of a declared operation")

counts = { passed: 0, known: 0, unexpected: 0, unscored: 0, unsupported: 0, unsupported_scored: 0 }
scored_run = { op: 0 for op in OPERATIONS }
errors = { op: 0 for op in OPERATIONS }
for case in live.values():
    if case.operation not in OPERATIONS:
        counts.unsupported += 1
        if case.expected != null: counts.unsupported_scored += 1
        continue
    if case.expected == null:
        counts.unscored += 1
        continue
    result = failure(case, observe(case))
    scored_run[case.operation] += 1
    if result == "error": errors[case.operation] += 1
    listed = KNOWN_FAILURES.get(case.id)
    if result == none:
        counts.passed += 1
        if listed: regressions.append(case.id + " now passes; remove it from KNOWN_FAILURES")
    else if listed and listed.outcome == result:
        counts.known += 1
    else:
        counts.unexpected += 1
        regressions.append(case.id + ": " + result)

if sum(scored_run.values()) == 0:
    regressions.append("no scored case ran")
for op in OPERATIONS:
    if scored_run[op] > 0 and errors[op] == scored_run[op]:
        regressions.append(op + " is unavailable: every scored case ended in error")

print report line for CORPUS, manifest.group, OPERATIONS and counts
require regressions is empty
```
