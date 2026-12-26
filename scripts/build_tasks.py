"""Build the rating prompts. Writes rating/tasks_40.jsonl (Claude) and rating/tasks_8.jsonl (smaller calls for local models; not used in the paper)."""
import random
from common import *
A = advisories(); K = kev(); U = json.load(open(P("config/utility.json")))
hits = utility_matches(A, U); asset = {a["id"]: a for a in U["assets"]}
mem = [a for a in A if a["date"] <= MEM_END]
pos = [a for a in mem if any(v["cve"] in K and K[v["cve"]] > a["date"] for v in a["vulns"])]
rest = [a for a in mem if a not in pos]
MEM = {a["id"] for a in pos} | {a["id"] for a in random.Random(20261225).sample(rest, 140 - len(pos))}
UT = {k[0] for k in hits}

def block(a, vs, unmasked, extra=""):
    m = (lambda s: s) if unmasked else mask
    names = [n if not ven or n.lower().startswith(ven.lower()) else ven + " " + n for ven, n in a["products"]]
    L = []
    if unmasked: L += [f"Advisory: {a['id']}, published {a['date']}"]
    L += [f"Title: {m(a['title'])}", f"Sectors: {m(a['sector'])}", f"Affected products: {m('; '.join(names[:12]))}" + (f"; and {len(names)-12} more" if len(names) > 12 else ""),
          f"Risk summary: {m(a['risk'])}"] + ([extra] if extra else []) + [""]
    for i, v in enumerate(vs, 1):
        L += [f"V{i}" + (f" ({v['cve']})" if unmasked else "") + f": {m(v['desc'])[:1500] or 'No description given.'}",
              f"   Weakness: {v['cwe'] or 'not given'}. CVSS vector: {v['vector'] or 'not given'}"]
    return "\n".join(L)

def build(chunk):
    out = []
    def add(kind, a, vs, un, sets, extra="", tag=""):
        for s in range(0, len(vs), chunk):
            c = vs[s:s+chunk]
            out.append(dict(task=f"{kind}|{'open' if un else 'masked'}|{a['id']}|{tag}{s//chunk}", kind=kind, unmasked=un, advisory=a["id"], sets=sets,
                            asset=tag.strip("|") or None, ids={f"V{i}": v["cve"] for i, v in enumerate(c, 1)}, prompt=block(a, c, un, extra)))
    for a in A:
        sets = [n for n, t in (("held", a["date"] >= HELD), ("mem", a["id"] in MEM), ("utility", a["id"] in UT)) if t] or ["rest"]
        uniq = list({v["cve"]: v for v in a["vulns"]}.values())
        add("rate", a, uniq, False, sets)
        if a["id"] in MEM: add("rate", a, uniq, True, ["mem"])
        by = {}
        for v in uniq:
            h = hits.get((a["id"], v["cve"]))
            if h: by.setdefault(max(h, key=lambda x: (asset[x]["class"], x)), []).append(v)
        for x, vs in by.items():
            add("alt", a, vs, False, ["utility"], f"Asset: {asset[x]['role']}. It controls: {asset[x]['function']}.", x + "|")
    order = {"mem": 0, "held": 1, "utility": 2, "rest": 3}
    return sorted(out, key=lambda t: (order[t["sets"][0]] if t["kind"] == "rate" else 2, t["task"]))

for ch in (40, 8):
    T = [t for t in build(ch) if ch == 40 or t["sets"] != ["rest"]]
    with open(P(f"rating/tasks_{ch}.jsonl"), "w") as f:
        for t in T: f.write(json.dumps(t, ensure_ascii=False) + "\n")
    core = [t for t in T if t["sets"] != ["rest"]]
    print(ch, "calls", len(T), "core calls", len(core), "core CVE ratings", sum(len(t["ids"]) for t in core), "all", sum(len(t["ids"]) for t in T), "prompt chars core", sum(len(t["prompt"]) for t in core), "all", sum(len(t["prompt"]) for t in T))
json.dump(sorted(MEM), open(P("config/memorisation_set.json"), "w"))
print("mem", len(MEM), "with later KEV", len(pos), "alt calls", sum(t["kind"] == "alt" for t in T))
leak = [t["task"] for t in T if not t["unmasked"] and re.search(r"CVE-\d{4}-\d{4}|ICS[AM]A?-\d\d-|SSVCv|\b20[12]\d\b|in the wild", t["prompt"])]
print("masked prompts with leaks", len(leak), leak[:5])
