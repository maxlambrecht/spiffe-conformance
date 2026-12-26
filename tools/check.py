"""Check the vector manifests before they are published.

Usage:
    python3 tools/check.py --spiffe-repo PATH
                           [--since TAG | --since-release] [--release VERSION]

PATH is a git clone of https://github.com/spiffe/spiffe that contains each
manifest's pinned commit. The check needs git and jsonschema, and always
covers the whole corpus of the repository this file is in:

- vectors/SHA256SUMS has one `<sha256>  <file>` line per manifest, with the
  manifest's current digest, and nothing else;
- each vectors/*.json manifest is ASCII JSON without duplicate keys, and is
  valid against schema/vectors.schema.json, which must itself be a valid
  JSON Schema;
- every operation a manifest uses has a contract in the schema that fixes the
  shape of its input and value, and every accepted case's value agrees with
  its input;
- live cases of a group with the same operation and input don't expect
  different outcomes or values. Other such cases only get a warning;
- the pinned document exists at the pinned commit with the pinned blob, and
  every quoted clause appears verbatim, up to whitespace, in the cited
  section's own text, not in one of its subsections;
- each group equals its file name, case IDs are unique across manifests,
  every operation and error category is both defined and used, and
  input_bytes, when present, is the UTF-8 length of the input.

With --since TAG, the manifests are also compared with the ones at TAG in
this repository. Removing a manifest or a case, changing a case's operation
or input, or un-retiring a case fails the check. Other changes a consumer can
observe are listed without failing: added cases, changed expected, value or
basis, cases becoming scored or unscored, newly retired cases, spec pins and
format_version.

--since-release is for CI, where HEAD is the commit being checked: it compares
with the highest vMAJOR.MINOR.PATCH tag reachable from HEAD's first parent, so
a tag push compares with the release before it. Without such a tag, it checks
without a comparison and says so.

--release VERSION, with either of them, also fails when a change needs a higher
level than VERSION by the table in docs/integration.md#versioning. Changes that
the table doesn't settle are listed without failing, for a maintainer to decide.

Prints one line per problem, for every manifest, then exits with 1 if there
were problems, 2 on a usage error and 0 otherwise.
"""

import argparse
import glob
import hashlib
import json
import os
import re
import subprocess
import sys

try:
    import jsonschema
    from referencing.exceptions import Unresolvable
except ImportError:
    print("check.py needs jsonschema: python3 -m pip install jsonschema", file=sys.stderr)
    sys.exit(2)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCHEMA = "schema/vectors.schema.json"
SUMS = "vectors/SHA256SUMS"
PATCH, MINOR, MAJOR = range(3)
LEVELS = ("PATCH", "MINOR", "MAJOR")
# Lines as `sha256sum` writes them in text mode. A `*` before the name marks
# binary mode, which `sha256sum -c` accepts but this file doesn't use.
SUMS_LINE = re.compile(r"([0-9a-f]{64})  ([^\s*/][^\s/]*)")
# Markdown (CommonMark) ATX headings and code fences, indented up to three
# spaces. A heading's number may stand alone, as in "### 2.1".
SURROGATE = re.compile("[\ud800-\udfff]")
RELEASE = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
HEADING = re.compile(r"^ {0,3}(#{1,6})(?:[ \t]+|$)(?:(\d+(?:\.\d+)*)\.?(?:[ \t]|$))?")
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")


def one_line(text):
    """Escape line breaks and unpaired surrogates from a manifest, so output
    stays one line per item and can always be printed."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode()
                   for c in text)


class Report:
    """Prints problems as they are found and counts them."""

    def __init__(self):
        self.count = 0

    def __call__(self, where, message):
        print(one_line(f"{where}: {message}"))
        self.count += 1


def short(text, limit=160):
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[:limit - 3] + "..."


def git(repo, *args):
    """Run git in repo and return (ok, stdout bytes)."""
    r = subprocess.run(["git", "-C", repo, *args], capture_output=True)
    return r.returncode == 0, r.stdout


def is_git_repo(path):
    return os.path.isdir(path) and git(path, "rev-parse", "--git-dir")[0]


# JSON

class JsonObject(dict):
    """A JSON object that remembers the keys it saw more than once."""
    duplicates = ()


def json_object(pairs):
    obj = JsonObject()
    duplicates = []
    for key, value in pairs:
        if key in obj:
            duplicates.append(key)
        obj[key] = value
    obj.duplicates = duplicates
    return obj


def reject_constant(name):
    raise ValueError(f"{name} is not valid JSON")


def parse_json(raw):
    """Parse bytes as strict JSON. Raises ValueError with a readable message."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as e:
        raise ValueError(f"not UTF-8 at byte {e.start}") from None
    return json.loads(text, object_pairs_hook=json_object,
                      parse_constant=reject_constant)


def unpaired_surrogates(node, path=()):
    """Yield (path, "key" or "string") for each one with an unpaired surrogate.

    Python's json accepts an escape such as \\ud800 without its pair; other
    parsers reject the document, and it can't be encoded as UTF-8.
    """
    if isinstance(node, str):
        if SURROGATE.search(node):
            yield path, "string"
    elif isinstance(node, dict):
        for key, value in node.items():
            if SURROGATE.search(key):
                yield path, "key"
            yield from unpaired_surrogates(value, path + (key,))
    elif isinstance(node, list):
        for i, value in enumerate(node):
            yield from unpaired_surrogates(value, path + (i,))


def duplicate_keys(node, path=()):
    """Yield (path, key) for every key that appears twice in one object."""
    if isinstance(node, JsonObject):
        for key in node.duplicates:
            yield path, key
        for key, value in node.items():
            yield from duplicate_keys(value, path + (key,))
    elif isinstance(node, list):
        for i, value in enumerate(node):
            yield from duplicate_keys(value, path + (i,))


def locate(rel, doc, path):
    """Name a position in a manifest, using the case ID instead of an index."""
    path = list(path)
    where = rel
    if len(path) >= 2 and path[0] == "cases" and isinstance(path[1], int):
        try:
            cid = doc["cases"][path[1]]["id"]
        except (KeyError, IndexError, TypeError):
            cid = None
        if isinstance(cid, str):
            where, path = f"{rel}: {cid}", path[2:]
    if path:
        where += ": " + "/".join(map(str, path))
    return where


def load_json(root, rel, report):
    """Read and parse a JSON file, reporting why it can't be used."""
    try:
        with open(os.path.join(root, rel), "rb") as f:
            raw = f.read()
    except OSError as e:
        report(rel, f"cannot read: {e.strerror}")
        return None, None
    try:
        doc = parse_json(raw)
    except ValueError as e:
        report(rel, f"invalid JSON: {e}")
        return raw, None
    for path, key in duplicate_keys(doc):
        report(locate(rel, doc, path), f'duplicate key "{key}"')
    surrogates = list(unpaired_surrogates(doc))
    for path, kind in surrogates:
        report(locate(rel, doc, path), f"unpaired surrogate in a {kind}; "
                                       "use a valid \\uXXXX pair or remove it")
    if surrogates:
        return raw, None
    if not isinstance(doc, dict):
        report(rel, f"must be a JSON object, not {json.dumps(doc)[:20]}")
        return raw, None
    return raw, doc


# Schema

def schema_messages(validator, doc):
    """Yield (path, message) for each schema violation, in document order."""
    def order(e):
        return [(0, p, "") if isinstance(p, int) else (1, 0, p) for p in e.absolute_path]

    for e in sorted(validator.iter_errors(doc), key=order):
        if e.validator == "not" and isinstance(e.validator_value, dict):
            # The default message repeats the whole value or case.
            forbidden = e.validator_value.get("pattern")
            fields = sorted({f for alt in e.validator_value.get("anyOf", [])
                             for f in alt.get("required", [])})
            message = (f"must not contain a character matching {forbidden}" if forbidden
                       else f"must not have {' or '.join(fields)} with this expected value")
        else:
            message = short(e.message)
        yield e.absolute_path, message


def contract_gap(validator, case):
    """Say which wrong shape the contract of a valid case's operation lets
    through, or return None.

    The case is the valid shape. The wrong ones differ from it in a way that
    every contract has to reject, so a rule that only describes a field fails.
    """
    inp, value = case["input"], case.get("value", {})
    unknown = {"unknown member": "x"}
    if isinstance(inp, str):
        inputs = {"an object": {}}
    else:
        inputs = {"a string": "", "an unknown member": {**inp, **unknown}}
        if inp:
            inputs["an empty object"] = {}
        for key in inp:
            inputs[f"null as {key}"] = {**inp, key: None}
    for label, wrong in inputs.items():
        if validator.is_valid({**case, "input": wrong}):
            return f"input in {SCHEMA}, which allows {label}"
    # Without an accepted case, this only finds out whether there is a rule.
    accepted = {k: v for k, v in case.items() if k not in ("error_category", "ambiguity")}
    values = {"an unknown member": {**value, **unknown}}
    if value:
        values["an empty object"] = {}
    for label, wrong in values.items():
        if validator.is_valid({**accepted, "expected": "accept", "value": wrong}):
            return f"value in {SCHEMA}, which allows {label}"
    return None


def load_schema(root, report):
    _, schema = load_json(root, SCHEMA, report)
    if schema is None:
        return None
    try:
        jsonschema.Draft202012Validator.check_schema(schema)
    except jsonschema.SchemaError as e:
        where = "/".join(map(str, e.absolute_path))
        report(SCHEMA, f"invalid schema at {where or 'top level'}: {short(e.message)}")
        return None
    return schema


# Specification

def sections(text):
    """Map each numbered section to its own text, without its subsections.

    A clause has to be cited at the section that states it: a sentence in 2.1
    isn't part of section 2 for this check.
    """
    lines = text.splitlines()
    heads, fence = [], None
    for i, line in enumerate(lines):
        f = FENCE.match(line)
        if fence:
            # Only a bare fence of the same character, at least as long, closes.
            if f and f.group(1)[0] == fence[0] and len(f.group(1)) >= len(fence) \
                    and not f.group(2).strip():
                fence = None
        elif f and not (f.group(1)[0] == "`" and "`" in f.group(2)):
            # A backtick on the opening line makes it inline code, like
            # ```spiffe://x``` in SPIFFE-ID.md.
            fence = f.group(1)
        elif m := HEADING.match(line):
            heads.append((i, len(m.group(1)), m.group(2)))
    out = {}
    for k, (start, level, num) in enumerate(heads):
        if num is None:
            continue
        # Own text ends at the next numbered heading, or at an unnumbered one
        # that isn't nested inside this section.
        end = next((i for i, lv, n in heads[k + 1:] if n is not None or lv <= level),
                   len(lines))
        out[num] = " ".join(" ".join(lines[start:end]).split())
    return out


class Spec:
    """Reads pinned documents from the specification repository."""

    def __init__(self, repo):
        self.repo = repo
        self.cache = {}

    def document(self, commit, document):
        """Return (blob, sections), or raise LookupError with the reason."""
        key = (commit, document)
        if key not in self.cache:
            self.cache[key] = self._read(commit, document)
        result = self.cache[key]
        if isinstance(result, str):
            raise LookupError(result)
        return result

    def _read(self, commit, document):
        if not git(self.repo, "rev-parse", "--verify", "--quiet", f"{commit}^{{commit}}")[0]:
            return (f"spec.commit {commit} not found in {self.repo}; "
                    "fetch it or use a fresh clone of the specification repository")
        ok, blob = git(self.repo, "rev-parse", "--verify", "--quiet", f"{commit}:{document}")
        if not ok:
            return f"spec.document {document} not found at commit {commit}"
        ok, raw = git(self.repo, "cat-file", "blob", blob.decode().strip())
        if not ok:
            return f"spec.document {document} at commit {commit} is not a file"
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            return f"spec.document {document} at commit {commit} is not UTF-8"
        return blob.decode().strip(), sections(text)


# Manifests

def value_problem(case):
    """Say why an accepted case's value disagrees with its input, if it does.

    This only checks that the case is internally consistent. It isn't a
    parser: whether the input is valid comes from the specification text the
    case quotes, not from code here.
    """
    op, inp, value = case["operation"], case["input"], case["value"]
    if op in ("parse_id", "parse_trust_domain") and re.search("[?#]", "".join(value.values())):
        return "value contains ? or #, which start a URI's query and fragment"
    if op == "parse_id":
        # No character outside ASCII lowercases to a letter of "spiffe", so
        # look-alikes such as U+017F LATIN SMALL LETTER LONG S don't match.
        scheme, sep, rest = inp.partition("://")
        trust_domain, slash, path = rest.partition("/")
        if not (sep and scheme.lower() == "spiffe" and trust_domain == value["trust_domain"]
                and slash + path == value["path"]):
            return ("value does not match input: trust_domain must be the input between "
                    "spiffe:// and the next /, and path the rest")
    elif op == "parse_trust_domain":
        if value["trust_domain"] != inp:
            return "value does not match input: trust_domain must equal the input"
    return None


def check_twins(rel, cases, report):
    """Fail when two scored live cases with the same operation and input expect
    different results, and warn about any other live cases that share both."""
    first = {}
    for c in cases:
        if "retired" in c:
            continue
        where = f"{rel}: {c['id']}"
        key = c["operation"], canonical(c["input"])
        twin = first.setdefault(key, c)
        if twin is c:
            continue
        if scored(twin) and scored(c) and not all(same(twin.get(k), c.get(k))
                                                  for k in ("expected", "value")):
            report(where, f"contradicts {twin['id']}, which has the same operation and "
                          "input but expects another outcome or value")
        else:
            print(one_line(f"warning: {where}: same operation and input as {twin['id']}"))
        if not scored(twin):
            # Compare later cases with a scored one.
            first[key] = c


def check_manifest(rel, m, schema, spec, seen, report):
    """Check one parsed manifest. seen maps case IDs to the manifest that has them."""
    valid = True
    for path, message in schema_messages(jsonschema.Draft202012Validator(schema), m):
        report(locate(rel, m, path), message)
        valid = False
    if not valid:
        # The remaining checks rely on the structure the schema guarantees.
        return

    group = os.path.basename(rel)[:-len(".json")]
    if m["group"] != group:
        report(rel, f"group is {m['group']!r}; it must equal the file name, {group!r}")

    check_twins(rel, m["cases"], report)

    case_validator = jsonschema.Draft202012Validator(
        {"$ref": "#/$defs/case", "$defs": schema.get("$defs", {})})
    no_contract = set()
    used_ops, used_cats = set(), set()
    for c in m["cases"]:
        where = f"{rel}: {c['id']}"
        if c["id"] in seen:
            report(where, f"duplicate ID (also in {seen[c['id']]})")
        else:
            seen[c["id"]] = rel
        op = c["operation"]
        used_ops.add(op)
        if op not in m["operations"]:
            report(where, f"operation {op} is not defined in operations")
        if op not in no_contract and (gap := contract_gap(case_validator, c)):
            no_contract.add(op)
            report(where, f"operation {op} has no contract for {gap}; add a rule for it "
                          "that fixes the shape of input and value, in the same change")
        for cat in c.get("error_category", []):
            used_cats.add(cat)
            if cat not in m["error_categories"]:
                report(where, f"error category {cat} is not defined in error_categories")
        if "input_bytes" in c:
            if not isinstance(c["input"], str):
                report(where, "input_bytes is only for string inputs")
            elif len(c["input"].encode("utf-8")) != c["input_bytes"]:
                report(where, f"input_bytes is {c['input_bytes']}, but the input "
                              f"is {len(c['input'].encode('utf-8'))} bytes in UTF-8")
        if c["expected"] == "accept" and op not in no_contract:
            problem = value_problem(c)
            if problem:
                report(where, problem)
    for op in sorted(set(m["operations"]) - used_ops):
        report(rel, f"operation {op} is defined but no case uses it")
    for cat in sorted(set(m["error_categories"]) - used_cats):
        report(rel, f"error category {cat} is defined but no case uses it")

    pin = m["spec"]
    try:
        blob, secs = spec.document(pin["commit"], pin["document"])
    except LookupError as e:
        report(rel, str(e))
        return
    if blob != pin["document_blob"]:
        report(rel, f"spec.document_blob is {pin['document_blob']}, but "
                    f"{pin['document']} at {pin['commit']} is blob {blob}")

    def check_clause(where, cl):
        body = secs.get(cl["section"])
        if body is None:
            report(where, f"no section {cl['section']} in {pin['document']}")
        elif " ".join(cl["text"].split()) not in body:
            report(where, f"clause not found in section {cl['section']}'s own text "
                          f"(subsections excluded): {short(cl['text'], 80)}")

    for name, cl in m["error_categories"].items():
        check_clause(f"{rel}: error category {name}", cl)
    for c in m["cases"]:
        for cl in c["clauses"]:
            check_clause(f"{rel}: {c['id']}", cl)


def check_sums(root, names, report):
    """Check vectors/SHA256SUMS against the manifests found."""
    try:
        with open(os.path.join(root, SUMS), "rb") as f:
            raw = f.read()
    except FileNotFoundError:
        report(SUMS, "missing; create it in vectors/ with: sha256sum *.json > SHA256SUMS")
        return
    lines = raw.split(b"\n")
    if lines[-1] == b"":
        lines.pop()
    entries = {}
    for n, line in enumerate(lines, 1):
        where = f"{SUMS}:{n}"
        text = line.decode("ascii", "replace")
        match = SUMS_LINE.fullmatch(text) if line.isascii() else None
        if not match:
            report(where, f"malformed line {short(repr(text), 100)}; "
                          'expected "<sha256 in lowercase hex>  <file name>"')
            continue
        digest, name = match.groups()
        if name in entries:
            first_digest, first = entries[name]
            report(where, f"duplicate line (same as line {first})" if digest == first_digest
                   else f"duplicate entry for {name} (also on line {first})")
            continue
        entries[name] = digest, n
    for name, (digest, n) in entries.items():
        if name not in names:
            report(f"{SUMS}:{n}", f"lists {name}, but there is no such manifest in vectors/")
            continue
        with open(os.path.join(root, "vectors", name), "rb") as f:
            actual = hashlib.sha256(f.read()).hexdigest()
        if actual != digest:
            report(f"{SUMS}:{n}", f"{name}: digest does not match the file, "
                                  f"whose SHA-256 is {actual}")
    for name in names:
        if name not in entries:
            report(SUMS, f"no entry for {name}")


# Comparison with a published tag

def cases_by_id(m):
    cases = m.get("cases") if isinstance(m, dict) else None
    out = {}
    for c in cases if isinstance(cases, list) else []:
        if isinstance(c, dict) and isinstance(c.get("id"), str):
            out.setdefault(c["id"], c)
    return out


def scored(c):
    return c.get("expected") in ("accept", "reject")


def show(value):
    return "null" if value is None else str(value)


def canonical(value):
    """JSON text that is equal for equal values, ignoring key order.

    false and 0 differ, and so do 1 and 1.0: inputs are fixed test data, and
    a typed consumer can read 1 and 1.0 differently.
    """
    return json.dumps(value, sort_keys=True)


def same(a, b):
    return canonical(a) == canonical(b)


def spec_of(m):
    spec = m.get("spec")
    return spec if isinstance(spec, dict) else {}


def compare(rel, tag, old, new, report, changes):
    """Fail on changes to a published case's identity; list other changes."""
    if old:
        for key in ("commit", "document", "document_blob"):
            a, b = spec_of(old).get(key), spec_of(new).get(key)
            if not same(a, b):
                changes.append(f"{rel}: spec.{key} {a} -> {b}")
        if not same(old.get("format_version"), new.get("format_version")):
            changes.append(f"{rel}: format_version {old.get('format_version')} -> "
                           f"{new.get('format_version')}")
    old_cases, new_cases = cases_by_id(old), cases_by_id(new)
    for cid, a in old_cases.items():
        where = f"{rel}: {cid}"
        b = new_cases.get(cid)
        if b is None:
            report(where, f"in {tag} but deleted; set retired instead, so the ID isn't reused")
            continue
        if not same(a.get("operation"), b.get("operation")):
            report(where, f"operation changed since {tag} ({a.get('operation')} -> "
                          f"{b.get('operation')}); a different operation needs a new case ID")
        if not same(a.get("input"), b.get("input")):
            report(where, f"input changed since {tag}; a different input needs a new case ID")
        if "retired" in a and "retired" not in b:
            report(where, f"retired in {tag} but no longer retired; a retired ID isn't reused")
        diffs = []
        if not same(a.get("expected"), b.get("expected")):
            diffs.append(f"expected {show(a.get('expected'))} -> {show(b.get('expected'))}")
        if not same(a.get("value"), b.get("value")):
            diffs.append("value changed")
        if not same(a.get("basis"), b.get("basis")):
            diffs.append(f"basis {a.get('basis')} -> {b.get('basis')}")
        if scored(a) != scored(b):
            diffs.append("now scored" if scored(b) else "now unscored")
        if "retired" not in a and "retired" in b:
            diffs.append("retired")
        if diffs:
            changes.append(f"{where}: {', '.join(diffs)}")
    for cid, b in new_cases.items():
        if cid not in old_cases:
            kind = "scored" if scored(b) else "unscored"
            changes.append(f"{rel}: {cid}: added ({kind}{', retired' if 'retired' in b else ''})")


def level_needs(rel, old, new):
    """Yield (level, change) by the table in docs/integration.md#versioning.

    The level is None where the table doesn't settle it. Changes that preserve
    scoring fit any level and aren't listed.
    """
    if old and not same(old.get("format_version"), new.get("format_version")):
        yield MAJOR, f"{rel}: format_version changed"
    old_cases = cases_by_id(old)
    for cid, b in cases_by_id(new).items():
        where = f"{rel}: {cid}"
        a = old_cases.get(cid)
        if a is None:
            if "retired" not in b:
                yield (MINOR, f"{where}: added (scored)") if scored(b) else \
                      (None, f"{where}: added (unscored)")
        elif "retired" in a:
            continue  # adapters don't run it
        elif not scored(a) and scored(b) and "retired" not in b:
            yield MINOR, f"{where}: now scored"
        else:
            changed = [k for k in ("expected", "value", "basis") if not same(a.get(k), b.get(k))]
            what = "retired" if "retired" in b else \
                changed and f"{' and '.join(changed)} changed"
            if what:
                yield (MAJOR, f"{where}: {what}") if scored(a) else \
                      (None, f"{where}: {what} (unscored)")


def check_level(tag, release, needs, report):
    """Fail on the changes that need a higher level than release has after tag."""
    a, b = version(tag), version(release)
    level = MAJOR if b[0] > a[0] else MINOR if b[1] > a[1] else PATCH
    for need, change in needs:
        if need is not None and need > level:
            report("--release", f"{change} needs a {LEVELS[need]}, "
                                f"but {release} is a {LEVELS[level]} after {tag}")
    unsettled = [change for need, change in needs if need is None]
    if unsettled and level < MAJOR:
        print(f"The versioning table doesn't settle whether {release} is enough for these; "
              "decide before tagging:")
        for change in unsettled:
            print(f"  {one_line(change)}")


def check_since(root, tag, current, report, release=None):
    """Compare current manifests (rel -> parsed or None) with those at tag."""
    ok, listing = git(root, "ls-tree", "--name-only", tag, "--", "vectors/")
    if not ok:
        report("--since", f"cannot list vectors/ at {tag}; nothing was compared")
        return
    published = sorted(p for p in listing.decode().splitlines()
                       if p.endswith(".json") and p.count("/") == 1)
    changes, needs = [], []
    failures = report.count
    for rel in published:
        if rel not in current:
            report(rel, f"in {tag} but missing; a published manifest is never removed")
            continue
        if not isinstance(current[rel], dict):
            continue  # already reported as invalid
        ok, raw = git(root, "show", f"{tag}:{rel}")
        if not ok:
            report("--since", f"cannot read {rel} at {tag}")
            continue
        try:
            old = parse_json(raw)
        except ValueError as e:
            report("--since", f"{rel} at {tag} is not valid JSON: {e}")
            continue
        if not isinstance(old, dict):
            report("--since", f"{rel} at {tag} is not a JSON object")
            continue
        compare(rel, tag, old, current[rel], report, changes)
        needs += level_needs(rel, old, current[rel])
    for rel, m in current.items():
        if rel not in published and isinstance(m, dict):
            changes.append(f"{rel}: new manifest")
            compare(rel, tag, {}, m, report, changes)
            needs += level_needs(rel, {}, m)
    if changes:
        print(f"Changes since {tag}:")
        for line in changes:
            print(f"  {one_line(line)}")
    else:
        other = "other " if report.count > failures else ""
        print(f"No {other}changes since {tag} to cases, spec pins or format_version.")
    if release:
        # Whether a schema change breaks the format is for a person to say.
        if not git(root, "diff", "--quiet", tag, "--", SCHEMA)[0]:
            needs.append((None, f"{SCHEMA}: changed"))
        check_level(tag, release, needs, report)


def version(tag):
    """The numbers of a vMAJOR.MINOR.PATCH tag, or None."""
    m = RELEASE.fullmatch(tag)
    return tuple(map(int, m.groups())) if m else None


def release_problem(root, tag, release):
    """Say why release can't be compared with tag, or return None."""
    if version(release) is None:
        return "is not a vMAJOR.MINOR.PATCH version"
    if tag is None or version(tag) is None:
        return "needs the previous release to compare with; name its tag with --since"
    if version(release) <= version(tag):
        return f"is not after {tag}"
    ok, tags = git(root, "tag", "--list")
    if not ok:
        return f"cannot be checked: cannot list the tags in {root}"
    between = [t for t in tags.decode().split()
               if version(t) and version(tag) < version(t) < version(release)]
    if between:
        return f"comes after {max(between, key=version)}; compare with that, not with {tag}"
    return None


def previous_release(root):
    """The highest release tag reachable from HEAD's first parent, or None.

    Raises LookupError when git fails.
    """
    ok, parents = git(root, "rev-list", "--parents", "-n", "1", "HEAD")
    if not ok:
        raise LookupError(f"cannot read HEAD in {root}")
    if len(parents.split()) < 2:
        return None
    ok, tags = git(root, "tag", "--list", "--merged", "HEAD^")
    if not ok:
        raise LookupError(f"cannot list the tags reachable from HEAD^ in {root}")
    return max(filter(version, tags.decode().split()), key=version, default=None)


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="check.py",
        description="Check the vector manifests in vectors/.")
    ap.add_argument("--spiffe-repo", required=True, metavar="PATH",
                    help="git clone of https://github.com/spiffe/spiffe with the pinned commits")
    since = ap.add_mutually_exclusive_group()
    since.add_argument("--since", metavar="TAG",
                       help="also compare the manifests with those at TAG")
    since.add_argument("--since-release", action="store_true",
                       help="compare with the previous vMAJOR.MINOR.PATCH release, as CI does")
    ap.add_argument("--release", metavar="VERSION",
                    help="with a comparison, also fail when the changes need a higher level "
                         "than VERSION, such as v1.2.3")
    # Lets the tests check a corpus in a temporary directory.
    ap.add_argument("--root", default=ROOT, help=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    root = args.root

    if not is_git_repo(args.spiffe_repo):
        ap.error(f"--spiffe-repo {args.spiffe_repo} is not a git repository")
    option = "--since-release" if args.since_release else "--since"
    if (args.since or args.since_release) and not is_git_repo(root):
        ap.error(f"{option} needs {root} to be a git checkout")
    tag = args.since
    if args.since_release:
        try:
            tag = previous_release(root)
        except LookupError as e:
            ap.error(f"--since-release: {e}")
        print(f"Comparing with {tag}, the previous release." if tag else
              "No release tag before HEAD; checking without a comparison.")
    elif tag is not None and not git(root, "rev-parse", "--verify", "--quiet",
                                     f"{tag}^{{commit}}")[0]:
        ap.error(f"--since {tag} is not a tag or commit in {root}; "
                 "fetch the tags or check the name")
    if args.release is not None:
        problem = release_problem(root, tag, args.release)
        if problem:
            ap.error(f"--release {args.release} {problem}")

    report = Report()
    names = sorted(os.path.basename(p)
                   for p in glob.glob(os.path.join(root, "vectors", "*.json")))
    if not names:
        report("vectors/", "no manifests (*.json) found")
    check_sums(root, names, report)

    schema = load_schema(root, report)
    spec = Spec(args.spiffe_repo)
    seen, current, cases = {}, {}, 0
    for name in names:
        rel = f"vectors/{name}"
        before = report.count
        raw, m = load_json(root, rel, report)
        if raw is not None and not raw.isascii():
            first = next(i for i, byte in enumerate(raw) if byte > 0x7F)
            line = raw.count(b"\n", 0, first) + 1
            report(rel, f"not ASCII (line {line}); "
                        "write non-ASCII characters as \\uXXXX escapes")
        current[rel] = m
        if m is not None and schema is not None:
            try:
                check_manifest(rel, m, schema, spec, seen, report)
            except Unresolvable as e:
                report(SCHEMA, f"$ref #{getattr(e, 'ref', '?')} does not resolve")
                schema = None
        if report.count == before and schema is not None:
            cases += len(m["cases"])
            print(f"{rel}: ok ({len(m['cases'])} cases)")

    if tag is not None:
        check_since(root, tag, current, report, args.release)

    if report.count:
        print(f"FAIL: {report.count} problem{'s' if report.count != 1 else ''}")
        return 1
    print(f"ok: {len(names)} manifest{'s' if len(names) != 1 else ''}, {cases} cases")
    return 0


if __name__ == "__main__":
    sys.exit(main())
