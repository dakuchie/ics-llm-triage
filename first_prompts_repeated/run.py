import json,subprocess,sys,os,re,tempfile,threading,hashlib,datetime,concurrent.futures as F
H=os.path.dirname(os.path.abspath(__file__)); model=sys.argv[1]; lim=int(sys.argv[2]) if len(sys.argv)>2 else None
S=open(H+"/system_old.txt").read(); T=[json.loads(l) for l in open(H+"/tasks_old.jsonl")]; out=f"{H}/{model}.jsonl"
done={json.loads(l)["task"] for l in open(out)} if os.path.exists(out) else set(); todo=[t for t in T if t["task"] not in done][:lim]
lock=threading.Lock(); stop=threading.Event(); empty=tempfile.mkdtemp(); st=dict(n=0,miss=0,cost=0.)
def one(t):
    best,meta,raw={},{},""
    for n in(1,2):
        if stop.is_set(): return
        try: r=subprocess.run(["claude","-p","--model",model,"--system-prompt",S,"--tools","","--strict-mcp-config","--setting-sources","","--no-session-persistence","--output-format","json"],input=t["prompt"],capture_output=True,text=True,cwd=empty,timeout=900); j=json.loads(r.stdout)
        except Exception as e: print("retry",t["task"],str(e)[:150],flush=True); continue
        if j.get("is_error"):
            m=str(j.get("result")); print("ERROR",m[:300],flush=True)
            if re.search(r"sign|auth|log ?in|limit|credit|model",m,re.I): stop.set(); return
            continue
        used=list(j.get("modelUsage",{}))
        if not any(u.startswith(model) for u in used): print("WRONG MODEL",used,flush=True); stop.set(); return
        m=re.search(r"\{.*\}",j["result"],re.S); g={}
        try: R=json.loads(m.group(0))["ratings"]
        except Exception: R=[]
        for x in R:
            k=str(x.get("id","")).strip(); k=re.sub(r"\s.*","",k)
            if k in t["ids"] and all(type(x.get(q)) is int and 0<=x[q]<=4 for q in("exploit","consequence")): g[t["ids"][k]]={"e":x["exploit"],"c":x["consequence"]}
        if len(g)>=len(best): best,raw,meta=g,j["result"],dict(models_used=used,cost_usd=j.get("total_cost_usd") or 0,attempts=n)
        if len(best)==len(t["ids"]): break
    if not raw: print("NOT SAVED",t["task"],flush=True); return
    with lock:
        open(out,"a").write(json.dumps(dict(task=t["task"],kind="rate",model=model,unmasked=t["unmasked"],advisory=t["advisory"],expected=len(t["ids"]),ratings=best,prompt_sha256=hashlib.sha256((S+t["prompt"]).encode()).hexdigest(),time=datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),raw=raw,**meta))+"\n")
        st["n"]+=1; st["miss"]+=len(t["ids"])-len(best); st["cost"]+=meta["cost_usd"]
        if st["n"]%40==0 or st["n"]==len(todo): print(f"{model} {st['n']}/{len(todo)} missing {st['miss']} ${st['cost']:.2f}",flush=True)
print(model,"to do",len(todo),"done",len(done),flush=True)
with F.ThreadPoolExecutor(4) as p: list(p.map(one,todo))
