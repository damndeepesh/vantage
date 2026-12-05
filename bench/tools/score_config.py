#!/usr/bin/env python3
"""Score the config-file detector against blind labels in bench/config/blind.json.

Usage: python3 bench/tools/score_config.py [--bin target/release/vantage]

Matching: maximum bipartite matching on (file, algorithm family) with a +-2 line tolerance, so a
nearby constant cannot steal a finding. ecdsa and ecdh are one family ("ec"): the curve says nothing
about which is meant (D-014). Every disagreement must carry a ruling in `adjudications`
(labeller_wrong, detector_wrong, out_of_scope, known_gap); an unruled one is an error.
"""
import collections, json, os, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TOL = 2

LEGACY = {"other:tls1.0", "other:tls1.1", "other:sslv3", "other:sslv2"}

def family(alg):
    if alg in LEGACY:
        return "tls-legacy"
    alg = alg.split(":")[0]
    return "ec" if alg in ("ecdsa", "ecdh") else alg

def match(labels, findings):
    """labels, findings: lists of (line, family). Returns (pairs, label_only, finding_only)."""
    adj = {i: [j for j, f in enumerate(findings) if f[1] == l[1] and abs(f[0] - l[0]) <= TOL] for i, l in enumerate(labels)}
    for i in adj:
        adj[i].sort(key=lambda j: abs(findings[j][0] - labels[i][0]))
    owner = {}
    def try_(i, seen):
        for j in adj[i]:
            if j in seen: continue
            seen.add(j)
            if j not in owner or try_(owner[j], seen):
                owner[j] = i
                return True
        return False
    for i in adj: try_(i, set())
    matched_l = set(owner.values())
    return (len(owner), [labels[i] for i in range(len(labels)) if i not in matched_l],
            [findings[j] for j in range(len(findings)) if j not in owner])

def main():
    binary = os.path.join(ROOT, "target/release/vantage")
    if "--bin" in sys.argv: binary = sys.argv[sys.argv.index("--bin") + 1]
    data = json.load(open(os.path.join(ROOT, "bench/config/blind.json")))
    rulings = {(a["repo"], a["file"], a["line"], family(a["algorithm"]), a["side"]): a for a in data.get("adjudications", [])}
    used, totals, unruled = set(), collections.Counter(), []
    for repo in data["repos"]:
        name = repo["repo"]
        out = subprocess.run([binary, "scan", os.path.join(ROOT, f"bench/.cache/cfg/{name}")], capture_output=True, text=True)
        if out.returncode not in (0, 3, 4): sys.exit(f"{name}: scan failed: {out.stderr[:200]}")
        found = collections.defaultdict(list)
        for f in json.loads(out.stdout)["findings"]:
            found[f["location"]["path"]].append((f["location"]["line"], family(f["algorithm"])))
        for fl in repo["files"]:
            labels = sorted({(u["line"], family(u["algorithm"])) for u in fl["uses"]})  # a line counts once per algorithm
            tp, lo, fo = match(labels, sorted(set(found.get(fl["file"], []))))
            totals["tp"] += tp
            for line, fam in lo:
                k = (name, fl["file"], line, fam, "labeller_only")
                (used.add(k) if k in rulings else unruled.append(k))
                totals["labeller_only"] += 1
            for line, fam in fo:
                k = (name, fl["file"], line, fam, "detector_only")
                (used.add(k) if k in rulings else unruled.append(k))
                totals["detector_only"] += 1
    ruled = collections.Counter(rulings[k]["ruling"] + "/" + k[4] for k in used)
    stale = [k for k in rulings if k not in used]
    for k in unruled: print("UNRULED", *k)
    for k in stale: print("STALE", *k)
    # Only rulings that confirm the detector is wrong count against it.
    fp = ruled["detector_wrong/detector_only"]
    fn = ruled["detector_wrong/labeller_only"]
    gap = ruled["known_gap/labeller_only"]
    tp = totals["tp"] + ruled["labeller_wrong/detector_only"]  # real uses the labeller missed
    print(f"matched {totals['tp']}, rulings: {dict(ruled)}")
    print(f"TP {tp}  FP {fp}  FN {fn}  KNOWN-GAP {gap}")
    if tp + fp: print(f"precision {100 * tp / (tp + fp):.1f}%")
    if tp + fn: print(f"in-scope recall {100 * tp / (tp + fn):.1f}%")
    if tp + fn + gap: print(f"overall recall {100 * tp / (tp + fn + gap):.1f}%")
    sys.exit(1 if unruled or stale else 0)

main()
