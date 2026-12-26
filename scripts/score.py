"""Score the ratings in rating/ratings. Writes results/results.json. Needs numpy. See README for what each results key means."""
import gzip, sys, collections as C, itertools
import numpy as np
from common import *
RAT = sys.argv[1] if len(sys.argv) > 1 else P("rating/ratings"); OUT = sys.argv[2] if len(sys.argv) > 2 else P("results"); os.makedirs(OUT, exist_ok=True)
B = 1000; R = {}
A = advisories(); adv = {a["id"]: a for a in A}; K = kev(); U = json.load(open(P("config/utility.json"))); asset = {a["id"]: a for a in U["assets"]}
poc = {c: day(d) for c, d in json.load(open(P("data/poc_github.json"))).items()}
info = {(a["id"], v["cve"]): v for a in A for v in a["vulns"]}
ENT = {(i, c): day(d) for i, m in json.load(open(P("data/entry_dates.json"))).items() for c, (d, r) in m.items()}  # date each CVE entered its advisory
MEM = set(json.load(open(P("config/memorisation_set.json"))))

# EPSS on the entry date; no score yet counts as 0
need = set(ENT.values()); allc = {k[1] for k in info}; ep = {}
for d in need | {END}:
    with gzip.open(P(f"data/ep/epss_scores-{d}.csv.gz"), "rt") as h: ep[d] = {p[0]: float(p[1]) for p in (l.split(",", 2) for l in h) if p[0] in allc}
epss = lambda aid, c: ep[ENT[aid, c]].get(c, 0.0)

# CISA SSVC tree, as Track 0, Track* 1, Attend 2, Act 3; columns = mission and well-being low, medium, high
TREE = {("none",0,0):(0,0,0),("none",0,1):(0,0,1),("none",1,0):(0,0,2),("none",1,1):(0,0,2),
        ("poc",0,0):(0,0,1),("poc",0,1):(0,1,2),("poc",1,0):(0,0,2),("poc",1,1):(0,1,2)}
def ssvc(aid, c):
    v = info[aid, c]; x = v["vector"]; s = adv[aid]["sector"].lower()
    auto = int("AV:N" in x and "PR:N" in x and "UI:N" in x and "AC:L" in x)
    total = int(("C:H" in x and "I:H" in x and "A:H" in x) or ("VC:H" in x and "VI:H" in x and "VA:H" in x))
    mw = 2 if re.search(r"water|energy|health|nuclear|dams|chemical", s) else 1
    return TREE["poc" if c in poc and poc[c] <= ENT[aid, c] else "none", auto, total][mw]

ratings = C.defaultdict(dict); meta = {}
for f in sorted(glob.glob(os.path.join(RAT, "*.jsonl"))):
    recs = {}; 
    for l in open(f): r = json.loads(l); recs[r["task"]] = r
    m = os.path.basename(f)[:-6]
    for r in recs.values():
        key = (m, "alt" if r["kind"] == "alt" else "open" if r["unmasked"] else "masked")
        for c, v in r["ratings"].items(): ratings[key][r["advisory"], c] = v
    meta[m] = dict(calls=len(recs), first=min(r["time"] for r in recs.values()), last=max(r["time"] for r in recs.values()), tool=sorted({r["tool"] for r in recs.values()}),
                   expected=sum(r["expected"] for r in recs.values()), returned=sum(len(r["ratings"]) for r in recs.values()), cost_usd=round(sum(r.get("cost_usd") or 0 for r in recs.values()), 2))
models = list(meta); R["runs"] = meta

def ap(s, y):
    o = np.argsort(-s, kind="stable"); s, y = s[o], y[o]; last = np.r_[s[1:] != s[:-1], True]
    tp = np.cumsum(y)[last]; n = np.arange(1, len(y) + 1)[last]; return float(np.sum(np.diff(np.r_[0, tp]) * tp / n) / tp[-1])
def auroc(s, y):
    n, p = np.sort(s[y == 0]), s[y == 1]; return float(np.mean((np.searchsorted(n, p, "left") + np.searchsorted(n, p, "right")) / 2 / len(n)))
def boots(groups, y, seed=0):
    g = C.defaultdict(list); [g[a].append(i) for i, a in enumerate(groups)]; g = [np.array(v) for v in g.values()]; rng = np.random.default_rng(seed); out = []
    while len(out) < B:
        ix = np.concatenate([g[t] for t in rng.integers(0, len(g), len(g))])
        if 0 < y[ix].sum() < len(ix): out.append(ix)
    return out
ci = lambda v: [round(float(x), 3) for x in np.percentile(v, [2.5, 97.5])]
pct = lambda s: (np.searchsorted(np.sort(s), s, "left") + np.searchsorted(np.sort(s), s, "right")) / 2 / len(s)

def cohort(keep, label, inside=None):
    first = {}
    for a in sorted(A, key=lambda a: (a["date"], a["id"])):
        if keep(a):
            for v in a["vulns"]:
                k = (a["id"], v["cve"])
                if (inside is None or inside(ENT[k])) and (v["cve"] not in first or ENT[k] < ENT[first[v["cve"]], v["cve"]]): first[v["cve"]] = a["id"]
    keys, y = [], []
    for c, aid in first.items():
        d = ENT[aid, c]; ev = [K.get(c)] + ([poc.get(c)] if label == "kev_poc" else [])
        ev = [e for e in ev if e]
        if any(e <= d for e in ev): continue
        keys.append((aid, c)); y.append(int(any((e - d).days <= 365 for e in ev)))
    return keys, np.array(y)

def score(keys, y, cols):
    """cols: name -> array. Metrics with advisory-level bootstrap intervals."""
    bs = boots([k[0] for k in keys], y); res = dict(n=len(y), positives=int(y.sum()), base=round(float(y.mean()), 4), rankings={}); keep = {}
    for n, s in cols.items():
        o = np.argsort(-s, kind="stable"); a = [ap(s[i], y[i]) for i in bs]; u = [auroc(s[i], y[i]) for i in bs]; keep[n] = (a, u)
        res["rankings"][n] = dict(ap=round(ap(s, y), 3), ap_ci=ci(a), auroc=round(auroc(s, y), 3), auroc_ci=ci(u),
                                  top5=int(y[o[:int(.05*len(y))]].sum()), top10=int(y[o[:int(.1*len(y))]].sum()))
    return res, keep

base = lambda keys: {"CVSS": np.array([info[k]["cvss"] or 0 for k in keys], float), "SSVC": np.array([ssvc(*k) for k in keys], float), "EPSS": np.array([epss(*k) for k in keys])}
R["SQ1"] = {}
every = lambda a: True
periods = {"held_out": (lambda a: a["date"] >= HELD, None), "held_out by entry date": (every, lambda d: d >= HELD), "pooled": (every, None), "2023-01 to 2025-06": (every, lambda d: d <= MEM_END), "2025-07 to 2026-06": (every, lambda d: MEM_END < d < HELD)}
for p, (keep, inside) in periods.items():
    for label in ("kev", "kev_poc"):
        keys, y = cohort(keep, label, inside); cols = base(keys); note = {}
        for m in models:
            r = ratings[m, "masked"]; have = np.array([k in r for k in keys])
            if have.mean() < .9: continue
            e = np.array([r[k]["e"] if k in r else np.nan for k in keys], float); note[m] = int((~have).sum()); e[~have] = np.nanmedian(e)
            cols[m] = e; cols[m + " + EPSS"] = (pct(e) + pct(cols["EPSS"])) / 2
        res, kp = score(keys, y, cols); res["ratings_filled_with_median"] = note
        res["auroc_minus_epss"] = {n: ci(np.array(kp[n][1]) - np.array(kp["EPSS"][1])) for n in cols if n != "EPSS"}
        R["SQ1"][p + "|" + label] = res

R["memorisation"] = {}
for label, scope in (("kev", "to 2025-06"), ("kev_poc", "to 2025-06"), ("kev", "all entries"), ("kev_poc", "all entries")):
    keys0, y0 = cohort(lambda a: a["id"] in MEM, label, (lambda d: d <= MEM_END) if scope == "to 2025-06" else None)
    for m in models:
        a, b = ratings[m, "masked"], ratings[m, "open"]; ok = [i for i, k in enumerate(keys0) if k in a and k in b]
        if len(ok) < .8 * len(keys0): continue
        keys = [keys0[i] for i in ok]; y = y0[ok]; cols = {"masked": np.array([a[k]["e"] for k in keys], float), "open": np.array([b[k]["e"] for k in keys], float), "EPSS": np.array([epss(*k) for k in keys])}
        res, kp = score(keys, y, cols)
        for j, n in enumerate(("ap", "auroc")): res[n + "_rise_ci"] = ci(np.array(kp["open"][j]) - np.array(kp["masked"][j]))
        R["memorisation"][m + "|" + label + "|" + scope] = res

def kappa(x, z, k=5):
    O = np.zeros((k, k)); np.add.at(O, (x, z), 1); E = np.outer(O.sum(1), O.sum(0)) / O.sum(); W = np.abs(np.subtract.outer(range(k), range(k))) / (k - 1)
    return float(1 - (W * O).sum() / (W * E).sum())
hits = utility_matches(A, U); cls = {k: max(asset[x]["class"] for x in v) for k, v in hits.items()}
R["SQ2"] = dict(utility_pairs=len(hits), utility_cves=len({k[1] for k in hits}))
for m in models:
    r = ratings[m, "alt"]; ks = [k for k in hits if k in r]
    if ks:
        x = np.array([r[k]["c"] for k in ks]); z = np.array([cls[k] for k in ks])
        R["SQ2"][m] = dict(n=len(ks), kappa_vs_class=round(kappa(x, z), 2), at_or_below_class=round(float((x <= z).mean()), 2), spread=np.bincount(x, minlength=5).tolist())
for m, n in itertools.combinations(models, 2):
    ks = [k for k in ratings[m, "masked"] if k in ratings[n, "masked"] and adv[k[0]]["date"] >= HELD]
    if ks: R["SQ2"][m + " vs " + n] = dict(n=len(ks), **{t: round(kappa(np.array([ratings[m, "masked"][k][q] for k in ks]), np.array([ratings[n, "masked"][k][q] for k in ks])), 2) for t, q in (("consequence", "c"), ("exploitation", "e"))})

# SQ3: one entry per utility CVE, at its first matching advisory
first = {}
for k in sorted(hits, key=lambda k: (ENT[k], k)): first.setdefault(k[1], k)
ks = [k for c, k in first.items() if not (c in K and K[c] <= ENT[k])]
reach = lambda k: max(U["reach"][str(asset[x]["level"])] for x in hits[k])
def av(k):
    m = re.search(r"AV:([NALP])", info[k]["vector"]); return U["attack_vector"][m.group(1)] if m else .6
S = {"CVSS": lambda k: info[k]["cvss"] or 0, "SSVC": lambda k: ssvc(*k) + (info[k]["cvss"] or 0) / 100, "EPSS": lambda k: epss(*k),
     "Asset-aware CVSS": lambda k: (info[k]["cvss"] or 0) * reach(k) * cls[k], "Asset-aware EPSS": lambda k: epss(*k) * reach(k) * cls[k]}
for m in models:
    al, ma = ratings[m, "alt"], ratings[m, "masked"]
    if sum(k in al and k in ma for k in ks) >= .9 * len(ks):
        S[m + " pipeline"] = lambda k, al=al, ma=ma: (al[k]["c"] * reach(k) * av(k) * (.2 + .2 * ma[k]["e"] + epss(*k)) if k in al and k in ma else 0)
refs = {"SQ3a": lambda k: cls[k] * (1 if k[1] in K else ep[END].get(k[1], 0)), "SQ3b": lambda k: cls[k] * int(k[1] in K or k[1] in poc)}
Q = C.defaultdict(list); [Q[ENT[k].year, (ENT[k].month - 1) // 3].append(k) for k in ks]
R["SQ3"] = dict(cves=len(ks), excluded_already_in_kev=len(first) - len(ks), quarters=len(Q), per_quarter=[len(v) for _, v in sorted(Q.items())])
rng = np.random.default_rng(0)
for bud in [U["budget_per_quarter"]] + U["budget_sensitivity"]:
    for rn, ref in refs.items():
        per = C.defaultdict(list)
        for q, v in sorted(Q.items()):
            tot = sum(map(ref, v))
            if not tot: continue
            for n, f in S.items():
                g = C.defaultdict(list); [g[f(k)].append(ref(k)) for k in v]; left, got = bud, 0   # ties share the remaining places
                for s in sorted(g, reverse=True):
                    t = min(left, len(g[s])); got += t * np.mean(g[s]); left -= t
                    if not left: break
                per[n].append(got / tot)
            per["Best possible"].append(sum(sorted(map(ref, v), reverse=True)[:bud]) / tot)
        res = {}
        for n, x in per.items():
            d = np.array(x) - np.array(per["EPSS"]); sg = rng.choice([-1, 1], (10000, len(d)))
            res[n] = dict(share=round(float(np.mean(x)), 3), p_vs_epss=round(float((np.sum(np.abs((sg * d).mean(1)) >= abs(d.mean()) - 1e-12) + 1) / 10001), 3))
        R["SQ3"][f"{rn}|budget {bud}"] = dict(quarters=len(per["EPSS"]), positives=sum(1 for k in ks if ref(k) > 0), shares=res)

att = json.load(open(P("data/attack.json")))["objects"]; ext = lambda o: next((r["external_id"] for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
live = [o for o in att if not o.get("revoked") and not o.get("x_mitre_deprecated")]; ids = {o["id"]: ext(o) for o in live if o["type"] in ("attack-pattern", "course-of-action")}
T = {ids[o["id"]] for o in live if o["type"] == "attack-pattern"}; M = {ids[o["id"]] for o in live if o["type"] == "course-of-action"}
link = {(ids.get(o["source_ref"]), ids.get(o["target_ref"])) for o in live if o["type"] == "relationship" and o["relationship_type"] == "mitigates"}
R["SQ4"] = {}
for m in models:
    r = ratings[m, "alt"]
    if r:
        tq = [[str(t).split(".")[0].strip() for t in v.get("techniques", [])] for v in r.values()]; mi = [str(v.get("mitigation", "")).strip() for v in r.values()]
        R["SQ4"][m] = dict(proposals=len(r), all_techniques_valid=round(float(np.mean([bool(t) and all(x in T for x in t) for t in tq])), 3), mitigation_valid=round(float(np.mean([x in M for x in mi])), 3),
                           linked=round(float(np.mean([any((x, t) in link for t in ts) for x, ts in zip(mi, tq)])), 3), top=C.Counter(mi).most_common(3))
json.dump(R, open(os.path.join(OUT, "results.json"), "w"), indent=1)
print(json.dumps(R, indent=1))
