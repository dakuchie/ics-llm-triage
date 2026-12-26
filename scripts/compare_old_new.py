"""Helpers for scoring the first run. Run old_dated.py, which applies the entry dates used in the paper."""
import collections,gzip,numpy as np
from common import *
OLD=P("first_run/results/")
A=advisories(); adv={a["id"]:a for a in A}; K=kev(); MEM=set(json.load(open(P("config/memorisation_set.json"))))
def ap(s,y):
    o=np.argsort(-s,kind="stable"); s,y=s[o],y[o]; last=np.r_[s[1:]!=s[:-1],True]
    tp=np.cumsum(y)[last]; n=np.arange(1,len(y)+1)[last]; return float(np.sum(np.diff(np.r_[0,tp])*tp/n)/tp[-1])
def apo(s,y):
    y=y[np.argsort(-s,kind="stable")]; return float((np.cumsum(y)/np.arange(1,len(y)+1))[y==1].mean())
def auc(s,y):
    n,p=np.sort(s[y==0]),s[y==1]; return float(np.mean((np.searchsorted(n,p)+np.searchsorted(n,p,"right"))/2/len(n)))
def old(m,u):
    d={}
    for l in open(OLD+f"llm_pre_{m}_{u}.jsonl"):
        r=json.loads(l)
        for x in r["ratings"] or []:
            if "id" not in x or not isinstance(x.get("exploit"),int): continue
            i=re.sub(r"\D.*$","",str(x["id"]).lstrip("V"))
            if i and 0<int(i)<=len(r["cves"]): d[r["adv"],r["cves"][int(i)-1]]=x["exploit"]
    return d
def new(m,u):
    d={}
    for l in open(P(f"rating/ratings/claude-{m}-5-5.jsonl")):
        r=json.loads(l)
        if r["kind"]=="rate" and r["unmasked"]==u:
            for c,v in r["ratings"].items(): d[r["advisory"],c]=v["e"]
    return d
rng=np.random.default_rng(0)
def run(name,a,b,ids):
    first={}
    for x in sorted((adv[i] for i in ids if i in adv),key=lambda a:(a["date"],a["id"])):
        for v in x["vulns"]: first.setdefault(v["cve"],x["id"])
    ks=[(i,c) for c,i in first.items() if (i,c) in a and (i,c) in b and not(c in K and K[c]<=adv[i]["date"])]
    y=np.array([int(c in K and (K[c]-adv[i]["date"]).days<=365) for i,c in ks]); M=np.array([a[k] for k in ks],float); U=np.array([b[k] for k in ks],float)
    g=collections.defaultdict(list); [g[k[0]].append(j) for j,k in enumerate(ks)]; g=[np.array(v) for v in g.values()]; D=[]
    while len(D)<1000:
        ix=np.concatenate([g[t] for t in rng.integers(0,len(g),len(g))])
        if y[ix].sum(): D.append((ap(U[ix],y[ix])-ap(M[ix],y[ix]),auc(U[ix],y[ix])-auc(M[ix],y[ix])))
    D=np.array(D); q=np.percentile(D,[2.5,97.5],axis=0).round(3)
    print(f"{name:34s} n {len(y)} pos {y.sum()} | tie-aware AP {ap(M,y):.3f}->{ap(U,y):.3f} CI {q[:,0]} | AUROC {auc(M,y):.3f}->{auc(U,y):.3f} CI {q[:,1]} | order-tied AP {apo(M,y):.3f}->{apo(U,y):.3f}")
    return [(k[1],int(M[j]),int(U[j])) for j,k in enumerate(ks) if y[j]]
oi={json.loads(l)["adv"] for l in open(OLD+"llm_pre_haiku_masked.jsonl")}; both=oi&MEM
print("old set",len(oi),"new set",len(MEM),"shared",len(both))
for m in("haiku","sonnet"):
    print(run(m+" OLD ratings, old set",old(m,"masked"),old(m,"unmasked"),oi))
    run(m+" NEW ratings, new set",new(m,False),new(m,True),MEM)
    print(run(m+" OLD ratings, shared advisories",old(m,"masked"),old(m,"unmasked"),both)); print(run(m+" NEW ratings, shared advisories",new(m,False),new(m,True),both))
# CVEs added to an advisory after its first release
import csv
def noscore(ids,lo,hi):
    out=[]
    for i in ids:
        a=adv[i]
        if lo<=a["date"]<hi:
            with gzip.open(P(f"data/ep/epss_scores-{a['date']}.csv.gz"),"rt") as h: have={l.split(",",1)[0] for l in h}
            for v in a["vulns"]: out.append((v["cve"],i,v["cve"] in have,int(v["cve"][4:8])>a["date"].year,v["cve"] in K and 0<(K[v["cve"]]-a["date"]).days<=365))
    return out
for n,ids in(("memorisation set",MEM),("held-out",{a["id"] for a in A if a["date"]>=HELD})):
    r=noscore(ids,START,dt.date(2027,1,1)); print(n,"pairs",len(r),"no EPSS on advisory date",sum(not x[2] for x in r),"CVE year later than advisory year",sum(x[3] for x in r)); print("  positives:",[(x[0],x[1],"no EPSS yet" if not x[2] else "scored") for x in r if x[4]])
