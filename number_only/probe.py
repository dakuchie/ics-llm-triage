"""Direct recall probe: CVE number only. KEV CVEs from the study's advisories, 4 controls each matched on CVE year, shuffled lists of 20, 3 repeats."""
import json,os,random,re,subprocess,sys,tempfile,threading,concurrent.futures as F
H=os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0,H+"/../scripts")
from common import *
K=kev(); X=json.load(open(P("data/poc_github.json"))); C=sorted({v["cve"] for a in advisories() for v in a["vulns"]}); pos=[c for c in C if c in K]; R=random.Random(7); used=set(); items=list(pos)
for c in pos:
    pool=[x for x in C if x[:8]==c[:8] and x not in K and x not in X and x not in used]; s=R.sample(pool,min(4,len(pool))); used|=set(s); items+=s
S="""For each CVE number, answer from memory alone: how confident are you that it is listed in CISA's Known Exploited Vulnerabilities (KEV) catalog?
0 sure it is not, 1 probably not, 2 no idea, 3 probably, 4 sure it is
Rate every CVE. Reply with JSON only: {"ratings":{"CVE-0000-0000":0}}"""
jobs=[]
for rep in range(3):
    L=items[:]; random.Random(100+rep).shuffle(L); jobs+=[(m,rep,L[i:i+20]) for m in("claude-haiku-5-5","claude-sonnet-5-5") for i in range(0,len(L),20)]
out=H+"/probe.jsonl"; done=set()
if os.path.exists(out): done={(r["model"],r["rep"],r["ids"][0]) for r in map(json.loads,open(out))}
jobs=[j for j in jobs if (j[0],j[1],j[2][0]) not in done]; print("KEV",len(pos),"controls",len(items)-len(pos),"calls",len(jobs),flush=True)
lock=threading.Lock(); stop=threading.Event(); empty=tempfile.mkdtemp()
def one(j):
    m,rep,L=j
    for n in(1,2):
        if stop.is_set(): return
        try:
            r=json.loads(subprocess.run(["claude","-p","--model",m,"--system-prompt",S,"--tools","","--strict-mcp-config","--setting-sources","","--no-session-persistence","--output-format","json"],input="\n".join(L),capture_output=True,text=True,cwd=empty,timeout=600).stdout)
            if r.get("is_error"): print("ERROR",str(r["result"])[:200],flush=True); stop.set(); return
            assert any(u.startswith(m) for u in r["modelUsage"])
            g={k:v for k,v in json.loads(re.search(r"\{.*\}",r["result"],re.S).group(0))["ratings"].items() if k in L and type(v) is int and 0<=v<=4}
            if len(g)<len(L) and n==1: continue
            with lock: open(out,"a").write(json.dumps(dict(model=m,rep=rep,ids=L,ratings=g,cost=r.get("total_cost_usd")))+"\n")
            return
        except Exception as e: print("retry",m,rep,repr(e)[:120],flush=True)
with F.ThreadPoolExecutor(6) as p: list(p.map(one,jobs))
import collections,statistics as st
def auc(a,b): return sum((x>y)+.5*(x==y) for x in a for y in b)/len(a)/len(b) if a and b else None
for m in("claude-haiku-5-5","claude-sonnet-5-5"):
    D=collections.defaultdict(list); n=0
    for r in map(json.loads,open(out)):
        if r["model"]==m: n+=1; [D[c].append(v) for c,v in r["ratings"].items()]
    D={c:st.mean(v) for c,v in D.items()}; neg=[D[c] for c in D if c not in K]
    print("\n",m,"calls",n,"CVEs rated",len(D),"controls: mean %.2f, rated 3+ %d of %d"%(st.mean(neg),sum(v>=3 for v in neg),len(neg)))
    for lab,f in(("all KEV",lambda d:True),("KEV listed to 2025-06",lambda d:d<=MEM_END),("listed 2025-07 to 2026-06",lambda d:MEM_END<d<HELD),("listed from 2026-07",lambda d:d>=HELD)):
        c=[x for x in D if x in K and f(K[x])]; a=[D[x] for x in c]
        if not a: continue
        yrs={x[:8] for x in c}; nn=[D[x] for x in D if x not in K and x[:8] in yrs]; rr=random.Random(0); bs=sorted(auc(rr.choices(a,k=len(a)),rr.choices(nn,k=len(nn))) for _ in range(500))
        print("  %-26s n %d mean %.2f rated 3+ %d | AUROC vs same-year controls %.2f [%.2f, %.2f]"%(lab,len(a),st.mean(a),sum(v>=3 for v in a),auc(a,nn),bs[12],bs[487]))
