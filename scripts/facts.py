"""Counts, costs and the EPSS timing check quoted in the paper."""
import collections,gzip,bisect,numpy as np
from common import *
A=advisories(); adv={a["id"]:a for a in A}; K=kev(); X={c:day(d) for c,d in json.load(open(P("data/poc_github.json"))).items()}; U=json.load(open(P("config/utility.json")))
E={(i,c):day(d) for i,m in json.load(open(P("data/entry_dates.json"))).items() for c,(d,r) in m.items()}
al=[(a,v) for a in A for v in a["vulns"]]; print("advisories",len(A),"first/last",min(a["date"] for a in A),max(a["date"] for a in A),"entries",len(al),"unique",len({v["cve"] for a,v in al}))
W=lambda v:bool({"workaround","mitigation"}&set(v["remediation"])); print("workaround/mitigation %.3f"%np.mean([W(v) for a,v in al]),"no vendor_fix %.3f"%np.mean(["vendor_fix" not in v["remediation"] for a,v in al])); k=[v for a,v in al if v["cve"] in K]; print("KEV entries",len(k),"with workaround %.3f"%np.mean([W(v) for v in k]),"unique KEV",len({v["cve"] for v in k}))
NEED={c for i,c in E}
def score(d,c,cache={}):
    if d not in cache:
        with gzip.open(P(f"data/ep/epss_scores-{d}.csv.gz"),"rt") as h: cache[d]={l.split(",",2)[0]:float(l.split(",",2)[1]) for l in h if l.split(",",1)[0] in NEED}
    return cache[d].get(c)
snaps=sorted(d for d in (day(os.path.basename(f)[12:22]) for f in glob.glob(P("data/ep/*.gz"))) if d.day in(1,15))
def ap(s,y):
    o=np.argsort(-s,kind="stable"); s,y=s[o],y[o]; l=np.r_[s[1:]!=s[:-1],True]; tp=np.cumsum(y)[l]; n=np.arange(1,len(y)+1)[l]; return float(np.sum(np.diff(np.r_[0,tp])*tp/n)/tp[-1])
for n,f in(("held-out",lambda a:a["date"]>=HELD),("2023-2026",lambda a:True)):
    first={}
    for i,c in sorted((k for k in E if f(adv[k[0]])),key=lambda k:(E[k],k[0])): first.setdefault(c,i)
    ks=[(i,c) for c,i in first.items() if not(c in K and K[c]<=E[i,c])]; y=np.array([int(c in K and (K[c]-E[i,c]).days<=365) for i,c in ks])
    s1=[score(E[k],k[1]) for k in ks]; sn=[snaps[min(bisect.bisect_left(snaps,E[k]),len(snaps)-1)] for k in ks]; s2=[score(d,k[1]) for d,k in zip(sn,ks)]
    z=lambda s:np.array([x or 0. for x in s]); print(n,"n",len(y),"pos",y.sum(),"| EPSS AP on entry date %.3f (no score %d) | twice-monthly snapshot AP %.3f (no score %d)"%(ap(z(s1),y),sum(x is None for x in s1),ap(z(s2),y),sum(x is None for x in s2)))
    if n=="held-out": print([(k[1],k[0],str(E[k]),"KEV",str(K[k[1]]),"entry-date",a,"snap",str(d),b) for k,a,d,b,q in zip(ks,s1,sn,s2,y) if q])
o=json.load(open(P("data/attack.json")))["objects"]; N={r["external_id"]:x["name"] for x in o if x["type"]=="course-of-action" for r in x.get("external_references",[]) if r.get("source_name")=="mitre-attack"}; print({m:N.get(m) for m in("M0937","M0930","M0801","M0807")})
MEM=set(json.load(open(P("config/memorisation_set.json")))); print("mem",len(MEM),min(adv[i]["date"] for i in MEM),max(adv[i]["date"] for i in MEM))
for f in("rating/ratings/claude-haiku-5-5.jsonl","rating/ratings/claude-sonnet-5-5.jsonl","first_prompts_repeated/claude-haiku-5-5.jsonl","first_prompts_repeated/claude-sonnet-5-5.jsonl","number_only/probe.jsonl"):
    R=[json.loads(l) for l in open(P(f))]; print(f,len(R),"$%.2f"%sum(r.get("cost_usd",r.get("cost")) or 0 for r in R),"ratings",sum(len(r["ratings"]) for r in R),"unique CVEs masked",len({c for r in R if r.get("kind")=="rate" and not r["unmasked"] for c in r["ratings"]}))
R=[json.loads(l) for l in open(P("rating/ratings/claude-haiku-5-5.jsonl"))]; print("haiku by kind",collections.Counter((r["kind"],r["unmasked"]) for r in R))
print("moved entries",sum(E[k]!=adv[k[0]]["date"] for k in E)); h=utility_matches(A,U); print("utility entries",len(h),"CVEs",len({c for i,c in h}),"in KEV",[(c,str(E[i,c]),str(K[c])) for i,c in h if c in K])
D=collections.defaultdict(list)
