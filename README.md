# spiffe-conformance

Language-neutral test vectors for the [SPIFFE specifications](https://github.com/spiffe/spiffe). Each vector is an input, an operation and an expected outcome, traced to a verbatim clause of a pinned spec commit. SDKs run them in their own unit tests.

This is an independent project. It is not an official SPIFFE project.

## What's here

| Path | Contents |
| --- | --- |
| `vectors/` | One JSON manifest per requirement group, and `SHA256SUMS` |
| `schema/vectors.schema.json` | The manifest format |
| `tools/check.py` | Checks manifests: schema, verbatim clause quotes against the pinned spec, case-ID uniqueness, digests |
| `ERRATA.md` | Published errata: scored expectations found wrong, until a release corrects them |

Groups: `spiffe-id` (SPIFFE-ID §2: ID and trust domain syntax and length).

## Rules for vectors

- Expected outcomes come only from the specification text. No implementation is the reference, and a case is written and reviewed before any implementation's result is considered.
- Each case quotes the clauses it relies on. `tools/check.py` fails if a quote isn't in the cited section of the pinned document.
- `expected` is `accept`, `reject` or `null`. `null` marks text that doesn't settle the outcome; the case states the ambiguity and is never asserted.
- `error_category` lists the rules an input breaks. It is informative: the specifications define no error kinds.
- Only specification requirements belong here. Implementation policy, hardening and API conventions stay in each implementation's own tests.
- A case's `input` and `operation` never change. A different input or operation is a new case with a new ID.
- A case keeps its ID when its expectation is corrected (see Versioning). A removed case stays in the manifest with `retired` saying why, so its ID is never reused.

## Using the vectors

1. Copy `vectors/<group>.json` and `vectors/SHA256SUMS` from a release tag into your test resources, and note the tag.
2. Check the copy in CI: `sha256sum -c --ignore-missing SHA256SUMS`.
3. For each case that isn't retired, classify the result as exactly one of:
   - **passed**: a scored case (`expected` is `accept` or `reject`) with the expected outcome, and for `accept`, the expected `value`;
   - **known failure**: a scored case your implementation fails and lists, with a public issue, in a known-failure list kept next to the test;
   - **unexpected failure**: a scored case your implementation fails and doesn't list;
   - **unscored**: `expected` is `null`; never asserted;
   - **unsupported**: an operation your implementation doesn't offer; not counted as scored.

   Declare the operations your integration supports next to the known-failure list. A case whose operation you declared but can't run is a failure, so losing an operation fails CI. A case whose operation you didn't declare is reported as unsupported.

## Reporting results

Report two things separately, and don't let one stand in for the other:

- **Conformance**: how many scored cases pass, with the five counts. A known failure is still a conformance failure. For example:

  `spiffe-conformance spiffe-id: conformance 50/53 scored cases pass | passed 50, known failures 3, unexpected failures 0, unscored 4, unsupported 1`

- **Regression**: whether anything changed against your known-failure list and your declared operations. Fail CI only on a change: an unexpected failure (including a declared operation that no longer runs), or a known failure that now passes (remove it from the list). For example:

  `spiffe-conformance spiffe-id: regression ok (no change from the known-failure list or declared operations)`

A green CI job means "no change against the known list or the declared operations", not "every scored case passes". Read the conformance line for that.

## Versioning

Releases are tagged `vMAJOR.MINOR.PATCH`. Each manifest pins its own spec commit and document blob, and the CHANGELOG lists, per case ID, every change a consumer's CI could observe.

- **PATCH** keeps scoring as it is: no scored case's `expected`, `value`, `basis` or scored status changes, and no scored case is added. Wording, clauses, notes, ambiguity text, error categories, metadata and tooling may change. Your CI result can't change.
- **MINOR** adds scored cases, or scores a case that was unscored. Existing scored expectations don't change: you may see new failures, never a changed verdict on a case you already ran.
- **MAJOR** changes a scored case's `expected`, `value` or `basis`, removes a scored case, or changes the manifest format incompatibly.

**Corrections.** A scored expectation found wrong against the pinned text keeps its ID and is corrected in a MAJOR release, with the reason and the spec citation in the CHANGELOG. Until then it is listed in `ERRATA.md` with the case, the issue and the intended correction. An erratum doesn't change scoring; it tells you why a case you fail may be wrong.

**Spec pin moves.** A move that leaves every cited clause unchanged is PATCH. For cases whose cited text changed, the rules above apply as for any other change.

## License

Apache-2.0. Quoted clauses are from [spiffe/spiffe](https://github.com/spiffe/spiffe), also Apache-2.0.
