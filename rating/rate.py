#!/usr/bin/env python3
"""Collect ratings. Python 3.9+, no extra packages. Safe to stop (Ctrl+C) and rerun: finished calls are skipped.

  python3 rate.py --model claude-haiku-5-5  --pilot      three test calls
  python3 rate.py --model claude-haiku-5-5  --sets all
  python3 rate.py --model claude-sonnet-5-5 --sets core
  python3 rate.py --model phi4-mini         --sets mem   (local, through Ollama)

Claude models run through the Claude Code command-line tool, which must be signed in.
"""
import argparse, concurrent.futures as F, datetime, hashlib, json, os, re, subprocess, sys, tempfile, threading, time, urllib.request
HERE = os.path.dirname(os.path.abspath(__file__))
ap = argparse.ArgumentParser()
ap.add_argument("--model", required=True); ap.add_argument("--sets", default="core", choices=["mem", "core", "all"])
ap.add_argument("--workers", type=int); ap.add_argument("--pilot", action="store_true")
o = ap.parse_args()
claude = o.model.startswith("claude"); workers = o.workers or (4 if claude else 1)
SYS = {k: open(os.path.join(HERE, "system_%s.txt" % n)).read() for k, n in (("rate", "rate"), ("alt", "alternatives"))}
tasks = [json.loads(l) for l in open(os.path.join(HERE, "tasks_40.jsonl" if claude else "tasks_8.jsonl"))]
if o.sets == "mem": tasks = [t for t in tasks if "mem" in t["sets"]]
if o.sets == "core": tasks = [t for t in tasks if t["sets"] != ["rest"]]
os.makedirs(os.path.join(HERE, "ratings"), exist_ok=True)
out = os.path.join(HERE, "ratings", o.model.replace(":", "_").replace("/", "_") + ".jsonl")
done = {json.loads(l)["task"] for l in open(out)} if os.path.exists(out) else set()
todo = [t for t in tasks if t["task"] not in done]
if o.pilot: todo = todo[:3]
lock, stop, empty = threading.Lock(), threading.Event(), tempfile.mkdtemp()

class Fatal(Exception): pass

def schema(t):
    p = {"id": {"type": "string", "enum": list(t["ids"])}, "c": {"type": "integer", "minimum": 0, "maximum": 4}}
    if t["kind"] == "rate": p["e"] = {"type": "integer", "minimum": 0, "maximum": 4}
    else: p.update(techniques={"type": "array", "items": {"type": "string"}, "maxItems": 3}, mitigation={"type": "string"}, control={"type": "string"})
    n = len(t["ids"])
    return {"type": "object", "properties": {"ratings": {"type": "array", "minItems": n, "maxItems": n, "items": {"type": "object", "properties": p, "required": list(p)}}}, "required": ["ratings"]}

def call(t):
    if claude:
        r = subprocess.run(["claude", "-p", "--model", o.model, "--system-prompt", SYS[t["kind"]], "--tools", "", "--strict-mcp-config",
                            "--setting-sources", "", "--no-session-persistence", "--output-format", "json"],
                           input=t["prompt"], capture_output=True, text=True, cwd=empty, timeout=900)
        try: j = json.loads(r.stdout)
        except ValueError: raise Fatal((r.stderr or r.stdout)[:400])
        if j.get("is_error"):
            m = str(j.get("result"))
            raise (Fatal if re.search(r"sign|auth|log ?in|limit|credit|model", m, re.I) else RuntimeError)(m[:400])
        used = list(j.get("modelUsage", {}))
        if not any(u.startswith(o.model) for u in used): raise Fatal("Asked for %s but got %s" % (o.model, used))
        return j["result"], {"models_used": used, "usage": j.get("usage"), "cost_usd": j.get("total_cost_usd")}
    body = {"model": o.model, "stream": False, "format": schema(t), "options": {"temperature": 0, "seed": 1, "num_ctx": 8192},
            "messages": [{"role": "system", "content": SYS[t["kind"]]}, {"role": "user", "content": t["prompt"]}]}
    q = urllib.request.Request("http://localhost:11434/api/chat", json.dumps(body).encode(), {"Content-Type": "application/json"})
    try: j = json.load(urllib.request.urlopen(q, timeout=3600))
    except urllib.error.HTTPError as e: raise Fatal(e.read().decode()[:400])
    except urllib.error.URLError as e: raise Fatal("Ollama isn't running: %s" % e)
    if j.get("prompt_eval_count", 0) > 7800: raise RuntimeError("prompt too long")
    return j["message"]["content"], {"prompt_tokens": j.get("prompt_eval_count"), "output_tokens": j.get("eval_count")}

def parse(t, text):
    m = re.search(r"\{.*\}", text, re.S); good = {}
    for r in json.loads(m.group(0))["ratings"] if m else []:
        k = str(r.get("id")).strip(); keys = ("e", "c") if t["kind"] == "rate" else ("c",)
        if k in t["ids"] and all(isinstance(r.get(x), int) and 0 <= r[x] <= 4 for x in keys): good[t["ids"][k]] = {x: v for x, v in r.items() if x != "id"}
    return good

def one(t):
    if stop.is_set(): return
    best, raw, meta, n = {}, "", {}, 0
    for n in (1, 2):
        try: raw_, meta_ = call(t); g = parse(t, raw_)
        except Fatal as e:
            if not stop.is_set(): stop.set(); print("\nSTOPPED: %s\nFix this, then run the same command again." % e)
            return
        except Exception as e: print("\nretry", t["task"], str(e)[:150]); time.sleep(5); continue
        if len(g) >= len(best): best, raw, meta = g, raw_, meta_
        if len(best) == len(t["ids"]): break
    if not raw: return
    rec = dict(task=t["task"], model=o.model, kind=t["kind"], unmasked=t["unmasked"], advisory=t["advisory"], sets=t["sets"], asset=t["asset"],
               time=datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"), attempts=n, expected=len(t["ids"]), ratings=best,
               prompt_sha256=hashlib.sha256((SYS[t["kind"]] + t["prompt"]).encode()).hexdigest(), raw=raw, tool=TOOL, **meta)
    with lock:
        with open(out, "a") as f: f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        S["n"] += 1; S["cost"] += meta.get("cost_usd") or 0; S["miss"] += len(t["ids"]) - len(best)
        el = time.time() - S["t"]; left = el / S["n"] * (len(todo) - S["n"])
        print("\r%d/%d done, %d ratings missing%s, about %d min left   " % (S["n"], len(todo), S["miss"], ", $%.2f by API prices" % S["cost"] if claude else "", left / 60), end="", flush=True)

try: TOOL = subprocess.run(["claude" if claude else "ollama", "--version"], capture_output=True, text=True).stdout.strip()
except FileNotFoundError: sys.exit("Can't find the %s command. Install it first." % ("claude" if claude else "ollama"))
S = dict(n=0, cost=0.0, miss=0, t=time.time())
print("%s: %d calls to make, %d already done" % (o.model, len(todo), len(done)))
try:
    with F.ThreadPoolExecutor(workers) as p: list(p.map(one, todo))
except KeyboardInterrupt: stop.set(); print("\nStopping after the current calls.")
print("\nSaved to", out)
