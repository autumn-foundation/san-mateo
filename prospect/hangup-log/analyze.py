"""PROSPECT: medians of the L2 runs against the registered lines."""
import json, statistics as st, sys
for store in ("sqlite", "pg"):
    rows = [json.loads(l) for l in open(f"{sys.argv[1]}/cost-{store}.jsonl")]
    by = {}
    for r in rows: by.setdefault(r["arm"], []).append(r)
    rate = lambda *a: [r["calls_per_s"] for x in a for r in by[x]]
    base = st.median(rate("A1", "A2")); a1, a2 = st.median(rate("A1")), st.median(rate("A2"))
    print(f"{store}: noise A1/A2 {abs(a1-a2)/base*100:.2f} % (line 3 %), control {base:.0f}/s")
    for a in ("A1", "A2", "B", "C", "D"):
        v = rate(a); p = st.median(r["p50_us"] for r in by[a])
        print(f"  {a:2} n={len(v)} median {st.median(v):.0f}/s ({(st.median(v)/base-1)*100:+.1f} %) range {min(v):.0f}-{max(v):.0f} p50 {p/1000:.2f} ms unlogged {sum(r['unlogged'] for r in by[a])}")
