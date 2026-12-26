"""Recall check on saved ratings: change in exploit rating when identifiers are shown, exploited vs other CVEs. Any KEV listing counts (recall does not need 'later')."""
import sys,os; H=os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0,H+"/../scripts")
import collections,numpy as np
from common import *
K=kev(); MEM=set(json.load(open(P("config/memorisation_set.json")))); X=json.load(open(P("data/poc_github.json")))
T=[json.loads(l) for l in open(P("rating/tasks_40.jsonl"))]; T=[t for t in T if t["kind"]=="rate" and t["advisory"] in MEM]
O=[json.loads(l) for l in open(H+"/tasks_old.jsonl")]
for n,S in(("new",T),("old",O)):
    print(n,"hidden prompts containing a CVE number:",sum(bool(re.search(r"CVE-\d{4}-\d+",t["prompt"])) for t in S if not t["unmasked"]),"| shown prompts missing one of their CVE numbers:",sum(any(c not in t["prompt"] for c in t["ids"].values()) for t in S if t["unmasked"]),"| shown",sum(t["unmasked"] for t in S))
def load(f):
    D={False:{},True:{}}
    for l in open(f):
        r=json.loads(l)
        if r["kind"]=="rate" and r["advisory"] in MEM:
            for c,v in r["ratings"].items(): D[r["unmasked"]][r["advisory"],c]=v["e"]
    return D
for m in("claude-haiku-5-5","claude-sonnet-5-5"):
    for n,f in(("new",P(f"rating/ratings/{m}.jsonl")),("old",f"{H}/{m}.jsonl")):
        D=load(f); per=collections.defaultdict(list)
        for k in D[False]:
            if k in D[True]: per[k[1]].append((k[0],D[False][k],D[True][k]))
        rows=[(v[0][0],c,np.mean([x[1] for x in v]),np.mean([x[2] for x in v])) for c,v in per.items()]
        for lab,pos in(("KEV",lambda c:c in K),("GitHub PoC, not KEV",lambda c:c in X and c not in K)):
            use=[r for r in rows if pos(r[1]) or not(r[1] in K or r[1] in X)]; y=np.array([pos(r[1]) for r in use]); d=np.array([r[3]-r[2] for r in use]); g=collections.defaultdict(list); [g[r[0]].append(i) for i,r in enumerate(use)]; g=[np.array(v) for v in g.values()]; rng=np.random.default_rng(0); B=[]
            while len(B)<2000:
                ix=np.concatenate([g[t] for t in rng.integers(0,len(g),len(g))])
                if y[ix].any(): B.append(d[ix][y[ix]].mean()-d[ix][~y[ix]].mean())
            print(f"{m} {n} prompts | {lab}: {y.sum()} CVEs, mean change {d[y].mean():+.2f} (up {(d[y]>0).sum()}, down {(d[y]<0).sum()}) vs others {d[~y].mean():+.2f}; extra {d[y].mean()-d[~y].mean():+.2f} CI {np.percentile(B,[2.5,97.5]).round(2).tolist()}")
