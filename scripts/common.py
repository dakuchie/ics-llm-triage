"""Shared parsing and masking. Python 3.9+, standard library only."""
import json, glob, re, datetime as dt, os
START, END, HELD = dt.date(2023,1,1), dt.date(2026,12,23), dt.date(2026,7,1)
MEM_END = dt.date(2025,6,30)
day = lambda s: dt.date.fromisoformat(s[:10])
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
P = lambda *a: os.path.join(ROOT, *a)

def kev():
    return {v["cveID"]: day(v["dateAdded"]) for v in json.load(open(P("data/kev.json")))["vulnerabilities"]}

def walk(node, vendor, out):
    for b in node.get("branches", []):
        v = b["name"] if b.get("category") == "vendor" else vendor
        if "product" in b: out[b["product"]["product_id"]] = (v or "", b["product"]["name"])
        walk(b, v, out)

EXPL = re.compile(r"[^.]*\b(exploit(ed|ation) in the wild|known exploited|public(ly)? (exploit|available exploit|known exploit)|known public exploit|actively exploited|proof[- ]of[- ]concept|KEV catalog|exploitation of this vulnerability has been)[^.]*\.?", re.I)
MASKS = [(re.compile(p, re.I), r) for p, r in [
    (r"https?://\S+", "[link]"),
    (r"\bCVE-\d{4}-\d{4,}\b", "[id]"), (r"\bICS(A|MA)-\d\d-\d{3}-\d\d\w?\b", "[id]"),
    (r"\b(SSA-\d+|SEVD-[\d-]+|SD\d{3,5}|PN\d{3,5}|GHSA-[\w-]+|ZDI-(CAN-)?[\d-]+|VDE-\d+-\d+|TALOS-[\d-]+|JVN\w*#?\d+|CNVD-[\d-]+|BDU:[\d-]+)\b", "[id]"),
    (r"\b(\d{4}-\d\d-\d\d|\d{1,2}/\d{1,2}/\d{2,4})\b", "[date]"),
    (r"\b(January|February|March|April|May|June|July|August|September|October|November|December)\s+(\d{1,2},?\s+)?(20\d\d)\b", "[date]"),
    (r"\b20[12]\d\b", "[year]")]]
def mask(s):
    for p, r in MASKS: s = p.sub(r, s)
    return s
# CISA appends SSVC vectors (exploitation status plus timestamp) to some descriptions: remove them.
SSVC = re.compile(r"\s*(A Stakeholder-Specific[^.]*\.)?\s*\(?SSVCv?\d?/\S+\)?")
clean = lambda s: re.sub(r"\s+", " ", EXPL.sub("", SSVC.sub(" ", s or ""))).strip()

def advisories():
    out = []
    for f in sorted(glob.glob(P("data/csaf/csaf_files/OT/white/202[3-6]/*.json"))):
        j = json.load(open(f)); d = j["document"]; t = d["tracking"]; pub = day(t["initial_release_date"])
        if not START <= pub <= END: continue
        prod = {}; walk(j.get("product_tree", {}), None, prod)
        for x in j.get("product_tree", {}).get("full_product_names", []): prod[x["product_id"]] = ("", x["name"])
        for r in j.get("product_tree", {}).get("relationships", []):
            x = r["full_product_name"]; base = prod.get(r["product_reference"], ("", ""))
            prod[x["product_id"]] = (prod.get(r["relates_to_product_reference"], base)[0], x["name"])
        note = lambda *k: " ".join(n["text"] for n in d.get("notes", []) if any(s in n.get("title", "").lower() for s in k))
        vs = []
        for v in j.get("vulnerabilities", []):
            if not v.get("cve"): continue
            desc = " ".join(n["text"] for n in v.get("notes", []) if n.get("category") in ("summary", "description", "general", "details"))
            best = None
            for s in v.get("scores", []):
                for k in ("cvss_v3", "cvss_v4"):
                    c = s.get(k)
                    if c and (best is None or (k == "cvss_v3" and best[2] != "cvss_v3") or (k == best[2] and c["baseScore"] > best[0])):
                        best = (c["baseScore"], c.get("vectorString", ""), k)
            aff = v.get("product_status", {}).get("known_affected", [])
            vs.append(dict(cve=v["cve"], desc=clean(desc), cwe=v.get("cwe", {}).get("name", ""), cvss=best[0] if best else None,
                           vector=best[1] if best else "", affected=[prod[a] for a in aff if a in prod],
                           remediation=sorted({r.get("category", "") for r in v.get("remediations", [])})))
        out.append(dict(id=t["id"], date=pub, title=d["title"], sector=note("sector"), risk=clean(note("advisory summary", "risk evaluation")),
                        products=sorted({p for p in prod.values()}), vulns=vs, revisions=len(t.get("revision_history", []))))
    return [a for a in out if a["vulns"]]

def utility_matches(advs, util):
    hits = {}
    for a in advs:
        for v in a["vulns"]:
            for s in util["assets"]:
                if s["match"] and any(re.search(s["match"][0], (ven + " " + a["title"]).lower()) and re.search(s["match"][1], name.lower())
                                      for ven, name in (v["affected"] or a["products"])):
                    hits.setdefault((a["id"], v["cve"]), []).append(s["id"])
    return hits
