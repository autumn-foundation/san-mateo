import re,statistics as st,sys
for f in sys.argv[1:]:
    d={}
    for l in open(f):
        lab=re.search(r'label=(\S+)',l).group(1)
        m=int(re.search(r'median_ns=(\d+)',l).group(1)); s=int(re.search(r'seal_ns=(\d+)',l).group(1))
        d.setdefault(lab,[]).append((m,s))
    print('==',f)
    med={k:st.median(x[0] for x in v) for k,v in d.items()}
    A=st.median([x[0] for x in d['A1']+d['A2']])
    for k in ['A1','A2','B','C']:
        ms=[x[0] for x in d[k]]; ss=[x[1] for x in d[k]]
        print(f"{k}: n={len(ms)} median={med[k]/1e6:.3f} ms min={min(ms)/1e6:.3f} max={max(ms)/1e6:.3f} seal_ns median={st.median(ss)}")
    print(f"A1 vs A2: {abs(med['A1']-med['A2'])/min(med['A1'],med['A2'])*100:.2f} %")
    for k in ['B','C']: print(f"cut {k} vs A(all): {(A-med[k])/A*100:.2f} %")
