"""Re-score the earlier run's memorisation ratings with corrected entry dates."""
import re,os
s=open(os.path.join(os.path.dirname(os.path.abspath(__file__)),"compare_old_new.py")).read()
s=s[:s.index("oi={json")].replace('MEM=set(','ENT={(i,c):day(d) for i,m in json.load(open(P("data/entry_dates.json"))).items() for c,(d,r) in m.items()}; MEM=set(')
s=s.replace('for v in x["vulns"]: first.setdefault(v["cve"],x["id"])','''for v in x["vulns"]:
            k=(x["id"],v["cve"])
            if (ALL or ENT[k]<=MEM_END) and (v["cve"] not in first or ENT[k]<ENT[first[v["cve"]],v["cve"]]): first[v["cve"]]=x["id"]''')
s=s.replace('K[c]<=adv[i]["date"])]','K[c]<=ENT[i,c])]').replace('(K[c]-adv[i]["date"]).days','(K[c]-ENT[i,c]).days')
exec(s)
oi={json.loads(l)["adv"] for l in open(OLD+"llm_pre_haiku_masked.jsonl")}
for ALL in (False,True):
    print("ALL ENTRIES" if ALL else "ENTRIES TO 2025-06")
    for m in("haiku","sonnet"):
        a,b=old(m,"masked"),old(m,"unmasked"); print(run(m+" OLD ratings, old set",a,b,oi)); run(m+" OLD ratings, shared",a,b,oi&MEM)
        a,b=new(m,False),new(m,True); print(run(m+" NEW ratings, new set",a,b,MEM)); run(m+" NEW ratings, shared",a,b,oi&MEM)
