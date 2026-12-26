"""Old vs new prompts: same advisories, CVEs and models. Main measure fixed in advance: difference in the hidden-to-shown rise, KEV label, entries to 2025-06."""
import sys,os; H=os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0,H+"/../scripts")
import collections,numpy as np
from common import *
E={(i,c):day(d) for i,m in json.load(open(P("data/entry_dates.json"))).items() for c,(d,r) in m.items()}; K=kev(); MEM=set(json.load(open(P("config/memorisation_set.json"))))
X={c:day(d) for c,d in json.load(open(P("data/poc_github.json"))).items()}
def ap(s,y):
    o=np.argsort(-s,kind="stable"); s,y=s[o],y[o]; l=np.r_[s[1:]!=s[:-1],True]; tp=np.cumsum(y)[l]; n=np.arange(1,len(y)+1)[l]; return float(np.sum(np.diff(np.r_[0,tp])*tp/n)/tp[-1])
def auc(s,y):
    n,p=np.sort(s[y==0]),s[y==1]; return float(np.mean((np.searchsorted(n,p)+np.searchsorted(n,p,"right"))/2/len(n)))
def load(f):
    D={False:{},True:{}}; N=0; miss=0
    for l in open(f):
        r=json.loads(l)
        if r["kind"]!="rate" or r["advisory"] not in MEM: continue
        N+=1; miss+=r["expected"]-len(r["ratings"])
        for c,v in r["ratings"].items(): D[r["unmasked"]][r["advisory"],c]=v["e"]
    return D,N,miss
for m in("claude-haiku-5-5","claude-sonnet-5-5"):
    O,no,mo=load(f"{H}/{m}.jsonl"); N,nn,mn=load(P(f"rating/ratings/{m}.jsonl")); print(f"\n{m}: old-prompt calls {no} missing {mo}; new-prompt calls {nn} missing {mn}")
    for label in("kev","kev_poc"):
        for scope in("to 2025-06","all"):
            first={}
            for k in sorted((k for k in E if k[0] in MEM and (scope=="all" or E[k]<=MEM_END)),key=lambda k:(E[k],k[0])): first.setdefault(k[1],k)
            ks,y=[],[]
            for c,k in first.items():
                ev=[e for e in [K.get(c)]+([X.get(c)] if label=="kev_poc" else []) if e]
                if any(e<=E[k] for e in ev) or not all(k in D[u] for D in(O,N) for u in(False,True)): continue
                ks.append(k); y.append(int(any((e-E[k]).days<=365 for e in ev)))
            y=np.array(y); V=[np.array([D[u][k] for k in ks],float) for D in(O,N) for u in(False,True)]
            g=collections.defaultdict(list); [g[k[0]].append(i) for i,k in enumerate(ks)]; g=[np.array(v) for v in g.values()]; rng=np.random.default_rng(0); B=[]
            while len(B)<1000:
                ix=np.concatenate([g[t] for t in rng.integers(0,len(g),len(g))])
                if y[ix].sum(): B.append([f(v[ix],y[ix]) for f in(ap,auc) for v in V])
            B=np.array(B); ci=lambda v:np.percentile(v,[2.5,97.5]).round(3).tolist()
            print(f" {label} | {scope} | n {len(y)} exploited {y.sum()}")
            for j,(nm,f) in enumerate((("AP",ap),("AUROC",auc))):
                a=[f(v,y) for v in V]; b=B[:,4*j:4*j+4]
                print(f"   {nm:5s} old {a[0]:.3f}->{a[1]:.3f} rise CI {ci(b[:,1]-b[:,0])} | new {a[2]:.3f}->{a[3]:.3f} rise CI {ci(b[:,3]-b[:,2])} | old rise minus new rise {a[1]-a[0]-a[3]+a[2]:+.3f} CI {ci(b[:,1]-b[:,0]-b[:,3]+b[:,2])}")
            if label=="kev" and scope!="all": print("   exploited [old hidden, old shown, new hidden, new shown]:",{ks[i][1]:[int(v[i]) for v in V] for i in np.flatnonzero(y)})
