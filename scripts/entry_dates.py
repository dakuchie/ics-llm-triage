"""Date each CVE entered its advisory. Writes data/entry_dates.json: {advisory: {cve: [date, rule]}}. Pass 1 lists the CVE records needed."""
import sys, collections
from common import *
CV=r"CVE-\d{4}-\d{4,}"
A={a["id"]:a for a in advisories()}; T={}
for f in glob.glob(P("data/csaf/csaf_files/OT/white/202[3-6]/*.json")):
    t=json.load(open(f))["document"]["tracking"]
    if t["id"] in A: T[t["id"]]=t
def additions(t):
    """-> named {cve: date}, bulk [dates of revisions that add CVEs without naming them all]"""
    named,bulk={},[]
    for r in sorted(t["revision_history"],key=lambda r:r["date"]):
        d=day(r["date"]); s=r.get("summary") or ""
        if d<=day(t["initial_release_date"]): continue
        for m in re.finditer(r"\b(?:added|adding|adds?|included?|addition of)\b(.*?)(?=(?:\.\s+|;\s*|\band\s+)?\b(?:updated?|removed?|added fix|clarif\w+|correct\w+|expanded|revised|modified)\b|$)",s,re.I|re.S):
            b=m.group(1)
            if re.match(r"\s*(?:a |the |new |additional )*(?:fix|remediation|mitigation|solution|patch|affected|product|version|workaround|acknowledg)",b,re.I): continue
            for c in re.findall(CV,b): named.setdefault(c,d)
            if re.search(r"\b\d+\s+(?:\w+\s+){0,3}(?:CVEs?|vulnerabilit)|\b(?:multiple|several|other|additional|new|more|various)\b[^.]{0,40}(?:CVEs|vulnerabilities)",b,re.I): bulk.append(d)
    return named,sorted(set(bulk))
info={i:additions(t) for i,t in T.items()}
if sys.argv[1]=="need":
    need=sorted({v["cve"] for i,a in A.items() if len(T[i]["revision_history"])>1 for v in a["vulns"] if v["cve"] not in info[i][0]})
    open(P("data/need_cve.txt"),"w").write("\n".join(need)+"\n"); print("named additions",sum(len([v for v in A[i]["vulns"] if v["cve"] in n]) for i,(n,b) in info.items()),"advisories with bulk additions",sum(bool(b) for n,b in info.values()),"records needed",len(need))
else:
    pub={}
    for f in glob.glob(P("data/cve/*.json")):
        try: m=json.load(open(f))["cveMetadata"]; pub[m["cveId"]]=day(m["datePublished"])
        except (KeyError,ValueError): pass
    out,C,late=collections.defaultdict(dict),collections.Counter(),[]
    for i,a in A.items():
        n,b=info[i]; revs=sorted(day(r["date"]) for r in T[i]["revision_history"] if day(r["date"])>a["date"])
        for v in a["vulns"]:
            c=v["cve"]; p=pub.get(c); d,r=a["date"],"initial"
            if c in n: d,r=n[c],"named in revision"
            elif p and (p-a["date"]).days>7:      # published over a week after the first release
                x=[q for q in b if q>=p-dt.timedelta(7)]; y=[q for q in revs if q>=p-dt.timedelta(7)]
                if x: d,r=x[0],"bulk revision"
                elif y: d,r=y[0],"next revision"
                else: r="published late, no revision"
            elif b and p: r="initial, but advisory has bulk additions"
            out[i][c]=[str(d),r]; C[r]+=1
            if int(c[4:8])>d.year: late.append((c,i,str(d),r))
    json.dump(out,open(P("data/entry_dates.json"),"w")); print(C); print("CVE year still later than entry year",len(late),late[:12])
    print("still published >7 days after entry",sum(1 for i,m in out.items() for c,(d,r) in m.items() if c in pub and (pub[c]-day(d)).days>7),"records without date",len(set(open(P("data/need_cve.txt")).read().split())-set(pub)))
    ds=sorted({x[0] for m in out.values() for x in m.values()}|{str(END)}); open(P("data/dates2.txt"),"w").write("\n".join(ds)+"\n"); print("EPSS dates needed",len(ds),"max",ds[-1])
