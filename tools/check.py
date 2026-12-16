"""Checks vector manifests.

Usage: python3 tools/check.py --spiffe-repo PATH [MANIFEST...]
       (default: every vectors/*.json)

PATH is a git clone of https://github.com/spiffe/spiffe containing each
manifest's pinned commit. Checks:
  1. the manifest is ASCII and valid against schema/vectors.schema.json;
  2. the pinned document's git blob equals spec.document_blob;
  3. every quoted clause (cases and error categories) appears verbatim, up to
     whitespace, inside the section it cites;
  4. case IDs are unique across all manifests;
  5. every error_category is defined in the manifest, and input_bytes matches;
  6. vectors/SHA256SUMS lists every manifest with its current digest.
Exits non-zero on the first manifest with problems, after printing them all.
Requires: jsonschema.
"""

import argparse
import glob
import hashlib
import json
import os
import re
import subprocess
import sys

import jsonschema

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HEADING = re.compile(r"^(#{1,6})\s+(\d+(?:\.\d+)*)\.?\s")


def norm(s):
    return " ".join(s.split())


def sections(text):
    """Map section number -> text of that section, subsections included."""
    lines = text.splitlines()
    heads = [(i, len(m.group(1)), m.group(2))
             for i, line in enumerate(lines) if (m := HEADING.match(line))]
    out = {}
    for k, (start, level, num) in enumerate(heads):
        end = next((i for i, lv, _ in heads[k + 1:] if lv <= level), len(lines))
        out[num] = norm("\n".join(lines[start:end]))
    return out


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], check=True,
                          capture_output=True).stdout


def check(path, repo, schema, seen):
    problems = []
    raw = open(path, "rb").read()
    try:
        raw.decode("ascii")
    except UnicodeDecodeError:
        problems.append("file is not ASCII")
    m = json.loads(raw)
    for e in jsonschema.Draft202012Validator(schema).iter_errors(m):
        problems.append(f"schema: {'/'.join(map(str, e.absolute_path))}: {e.message}")
    if problems:
        return problems

    spec = m["spec"]
    obj = f"{spec['commit']}:{spec['document']}"
    if git(repo, "rev-parse", obj).decode().strip() != spec["document_blob"]:
        problems.append(f"document_blob does not match {obj}")
    secs = sections(git(repo, "show", obj).decode("utf-8"))

    def quote_ok(where, cl):
        body = secs.get(cl["section"])
        if body is None:
            problems.append(f"{where}: no section {cl['section']}")
        elif norm(cl["text"]) not in body:
            problems.append(f"{where}: clause not found in §{cl['section']}: {cl['text'][:60]}")

    for name, cl in m["error_categories"].items():
        quote_ok(f"category {name}", cl)
    for c in m["cases"]:
        if c["id"] in seen:
            problems.append(f"{c['id']}: duplicate ID (also in {seen[c['id']]})")
        seen[c["id"]] = path
        if c["operation"] not in m["operations"]:
            problems.append(f"{c['id']}: unknown operation")
        for cl in c["clauses"]:
            quote_ok(c["id"], cl)
        for cat in c.get("error_category", []):
            if cat not in m["error_categories"]:
                problems.append(f"{c['id']}: unknown category {cat}")
        if "input_bytes" in c and len(c["input"].encode()) != c["input_bytes"]:
            problems.append(f"{c['id']}: input_bytes mismatch")
    return problems


def check_sums(paths):
    sums_path = os.path.join(ROOT, "vectors", "SHA256SUMS")
    listed = {}
    for line in open(sums_path, encoding="ascii"):
        digest, name = line.split()
        listed[name] = digest
    problems = []
    for p in paths:
        name = os.path.basename(p)
        digest = hashlib.sha256(open(p, "rb").read()).hexdigest()
        if listed.get(name) != digest:
            problems.append(f"SHA256SUMS: {name} should be {digest}")
    return problems


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--spiffe-repo", required=True)
    ap.add_argument("manifests", nargs="*")
    args = ap.parse_args()
    paths = args.manifests or sorted(glob.glob(os.path.join(ROOT, "vectors", "*.json")))
    schema = json.load(open(os.path.join(ROOT, "schema", "vectors.schema.json")))
    seen, failed = {}, False
    for p in paths:
        problems = check(p, args.spiffe_repo, schema, seen)
        for msg in problems:
            print(f"{os.path.basename(p)}: {msg}")
        failed |= bool(problems)
        print(f"{os.path.basename(p)}: {'FAIL' if problems else 'ok'}")
    sums = check_sums(paths)
    for msg in sums:
        print(msg)
    sys.exit(1 if failed or sums else 0)


if __name__ == "__main__":
    main()
