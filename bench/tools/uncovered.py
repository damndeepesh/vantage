#!/usr/bin/env python3
"""Count references to crypto packages that no detector rule covers (a coverage aid, not a metric).

Usage: bench/tools/uncovered.py <repo-name> ...   (reads bench/.cache/<name>)

For every Go file it resolves import aliases of crypto packages (stdlib `crypto/*`,
`golang.org/x/crypto/*`) and counts `alias.Identifier` references whose (package,
identifier) pair has no rule in src/detectors/go_rules.rs. Types and constants are
included, so read it as "API surface we do not look at", not as missed findings.
"""
import collections, os, re, sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RULES_RS = open(f"{ROOT}/src/detectors/go_rules.rs").read()
CONSTS = dict(re.findall(r'const (\w+): &str = "([^"]+)";', RULES_RS))
RULES = set()
for m in re.finditer(r'rule\(\s*(?:(\w+)|"([^"]+)"),\s*"(\w+)"', RULES_RS[RULES_RS.index("static RULES"):]):
    RULES.add((CONSTS[m.group(1)] if m.group(1) else m.group(2), m.group(3)))

IMPORT = re.compile(r'^\s*(?:(\w+|\.|_)\s+)?"([^"]+)"\s*(?://.*)?$')
CRYPTO = re.compile(r"^(crypto(/|$)|golang\.org/x/crypto/)")


def code(line):
    line = re.sub(r'`[^`]*`', '""', line)
    line = re.sub(r'"(?:[^"\\]|\\.)*"', '""', line)
    return line.split("//")[0]


def main(names):
    per_pkg = collections.Counter()
    top = collections.defaultdict(collections.Counter)
    for name in names:
        base = f"{ROOT}/bench/.cache/{name}"
        for dirpath, dirs, files in os.walk(base):
            dirs[:] = [d for d in dirs if d not in (".git", "vendor")]
            for f in files:
                if not f.endswith(".go"):
                    continue
                lines = open(os.path.join(dirpath, f), errors="replace").read().split("\n")
                aliases, block = {}, False
                for ln in lines:
                    t = ln.strip()
                    if t.startswith("import ("):
                        block = True
                        continue
                    if block and t == ")":
                        block = False
                        continue
                    m = IMPORT.match(ln if block else t[7:]) if (block or t.startswith("import ")) else None
                    if m and CRYPTO.match(m.group(2)) and m.group(1) not in (".", "_"):
                        aliases[m.group(1) or m.group(2).split("/")[-1]] = m.group(2)
                for ln in lines:
                    for alias, ident in re.findall(r"\b(\w+)\.([A-Z]\w*)", code(ln)):
                        pkg = aliases.get(alias)
                        if pkg and (pkg, ident) not in RULES:
                            per_pkg[pkg] += 1
                            top[pkg][ident] += 1
    for pkg, n in per_pkg.most_common():
        idents = ", ".join(f"{i} {c}" for i, c in top[pkg].most_common(4))
        print(f"{n:6d}  {pkg}  ({idents})")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    main(sys.argv[1:])
