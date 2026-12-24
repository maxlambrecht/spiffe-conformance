# spiffe-conformance

Language-neutral test vectors for SPIFFE implementations. Run them in your existing test suite using a small adapter. Each case includes its input, expected outcome and the specification clauses that justify it.

This is an independent project. It isn't part of, or endorsed by, the SPIFFE project.

## What's covered

| Group | Specification | Operations | Cases |
| --- | --- | --- | --- |
| `spiffe-id` | [SPIFFE-ID §2](https://github.com/spiffe/spiffe/blob/14c9d4ff5094a8a6bd1613136bba3d4e46a799f7/standards/SPIFFE-ID.md#2-spiffe-identity): SPIFFE ID and trust domain name syntax and length | `parse_id`, `parse_trust_domain` | 59: 55 scored, 4 unscored |
| `x509-svid` | [X509-SVID §5](https://github.com/spiffe/spiffe/blob/14c9d4ff5094a8a6bd1613136bba3d4e46a799f7/standards/X509-SVID.md#5-validation): the rules for the leaf certificate when a validator authenticates a peer. [Out of scope](docs/integration.md#the-x509-svid-group): path validation, which `x509-path` covers, SPIFFE ID syntax and handshake behavior | `validate_svid` | 26: 14 scored, all expecting a rejection, and 12 unscored |
| `jwt-svid` | [JWT-SVID §2 to §5](https://github.com/spiffe/spiffe/blob/14c9d4ff5094a8a6bd1613136bba3d4e46a799f7/standards/JWT-SVID.md#4-token-signing-and-validation): what a validator rejects when it validates a token for an audience. [Out of scope](docs/integration.md#the-jwt-svid-group): choosing the trust domain's keys, clock leeway and replay protection | `validate_jwt_svid` | 34: 25 scored, all expecting a rejection, and 9 unscored |
| `bundle-selection` | [SPIFFE Workload API §4.6](https://github.com/spiffe/spiffe/blob/14c9d4ff5094a8a6bd1613136bba3d4e46a799f7/standards/SPIFFE_Workload_API.md#46-federated-bundles) and [§6.3](https://github.com/spiffe/spiffe/blob/14c9d4ff5094a8a6bd1613136bba3d4e46a799f7/standards/SPIFFE_Workload_API.md#63-jwt-svid-validation): a validator with the bundles of several trust domains uses the one of the SVID's own trust domain. [Out of scope](docs/integration.md#the-bundle-selection-group): the SPIFFE bundle format, bundle updates and keys shared by trust domains | `validate_jwt_with_bundles`, `validate_x509_with_bundles` | 19: 15 scored, all expecting a rejection, and 4 unscored |
| `x509-path`, not in a tag yet | [X509-SVID §5.1](https://github.com/spiffe/spiffe/blob/14c9d4ff5094a8a6bd1613136bba3d4e46a799f7/standards/X509-SVID.md#51-path-validation), which requires RFC 5280 path validation: what a validator rejects when it validates the certification path of a peer's X.509-SVID. [Out of scope](docs/integration.md#the-x509-path-group): DNS name constraints, certificate policies, revocation, alternative paths, limits on algorithms or chain length, and handshake behavior | `validate_svid` | 28: 20 scored, all expecting a rejection, and 8 unscored |

Each group is one JSON manifest in [`vectors/`](vectors). Here is a case from `vectors/spiffe-id.json`, abbreviated to the first of its two clauses:

```json
{
  "id": "V-SID-002",
  "operation": "parse_id",
  "input": "spiffe://example.org",
  "expected": "accept",
  "value": {
    "trust_domain": "example.org",
    "path": ""
  },
  "basis": "mandatory",
  "clauses": [
    {
      "section": "2",
      "text": "a site-specific `hier-part` which includes an authority component and an optional path"
    }
  ],
  "rule": "valid ID without a path",
  "note": "This tests string parsing only. Whether an ID without a path is acceptable in a particular SVID role is for the SVID specifications to decide."
}
```

## Quick start

1. Fetch a manifest, here `spiffe-id.json`, and `SHA256SUMS` from a tag into a new directory, and check the manifest's digest. The commands stop at the first failure, so a failed download can't leave older files that pass the check:

   ```bash
   tag=v0.5.0
   base="https://raw.githubusercontent.com/maxlambrecht/spiffe-conformance/$tag/vectors"
   mkdir "spiffe-conformance-$tag" && cd "spiffe-conformance-$tag" &&
     curl -fsSLO "$base/spiffe-id.json" &&
     curl -fsSLO "$base/SHA256SUMS" &&
     sum=$(grep -E '^[0-9a-f]{64}  spiffe-id\.json$' SHA256SUMS) &&
     printf '%s\n' "$sum" | sha256sum -c -
   ```

   Move the files into your test resources. Where `sha256sum` isn't available, use `shasum -a 256 -c -`.

2. Write an adapter that asserts the manifest's digest and `format_version`, then [classifies each case](docs/integration.md#classify-each-case): retired cases are skipped, and cases of operations you don't declare (unsupported) or with `expected: null` (unscored) aren't run, except for a [setup check](docs/integration.md#check-the-setup-first) in every group but `spiffe-id`. It runs every other case's `input` through your implementation's operation, unmodified, and compares the outcome with `expected` and, on accept, `value`.

3. Keep a list of the cases your implementation is known to fail, each with its failure outcome and a public issue. CI then fails when results change against that list or a declared operation stops working; see [What fails CI](docs/integration.md#what-fails-ci).

[Running the vectors in your test suite](docs/integration.md) is the contract for the adapter: how to classify each case, what counts as a rejection, how to compare `value`, what fails CI and how to report results.

## Versions

Pin a tag; `main` isn't a stable reference. A PATCH tag doesn't change scored results, a MINOR tag adds scored cases, and a MAJOR tag can change or retire them. See [Versioning](docs/integration.md#versioning) and the [CHANGELOG](CHANGELOG.md).

## Contributing

New cases and corrections are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache-2.0. The quoted clauses are from [spiffe/spiffe](https://github.com/spiffe/spiffe), also Apache-2.0.
