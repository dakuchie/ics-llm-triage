"""Figures 1 and 2 (600 dpi PNG, PDF and data CSV). Run from the repository root."""
import json,csv,collections,random,statistics as st,matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot as plt,sys
from matplotlib.ticker import MultipleLocator
from common import *
plt.rcParams.update({"font.family":"Arial","font.size":9,"axes.linewidth":1.2,"pdf.fonttype":42}); BL,OR="#2a78d6","#c8571b"
R=json.load(open("results/results.json")); K=kev()
def save(f,n,head,rows):
    f.savefig(f"figures/{n}_origin.png",dpi=600,facecolor="white"); f.savefig(f"figures/{n}_origin.pdf",facecolor="white"); plt.close(f)
    w=csv.writer(open(f"figures/{n[:4]}_origin_data.csv","w",newline="")); w.writerow(head); w.writerows(rows)
def frame(a):
    a.set_ylim(0,1.1); a.yaxis.set_major_locator(MultipleLocator(.2)); a.yaxis.set_minor_locator(MultipleLocator(.1))
    a.tick_params(axis="y",which="major",direction="in",length=5,width=1.2,right=True); a.tick_params(axis="y",which="minor",direction="in",length=3,width=1,right=True); a.tick_params(axis="x",direction="in",length=4,width=1.2)
    a.axhline(.5,color="black",ls=(0,(5,3)),lw=1,zorder=1)
EB=dict(fmt="none",elinewidth=1.3,capsize=3.5,capthick=1.3,zorder=2)
# Figure 1
N=[("CVSS","CVSS"),("SSVC","SSVC"),("EPSS","EPSS"),("claude-haiku-5-5","Haiku rating"),("claude-sonnet-5-5","Sonnet rating"),("claude-haiku-5-5 + EPSS","Haiku + EPSS"),("claude-sonnet-5-5 + EPSS","Sonnet + EPSS")]
f,a=plt.subplots(figsize=(7,3.9)); frame(a); rows=[[n] for _,n in N]
for j,(l,c,m,face,t) in enumerate((("held_out|kev","black","o","black","KEV (6 of 1,546 CVEs)"),("held_out|kev_poc","#707070","s","white","KEV or GitHub proof of concept (15 of 1,479)"))):
    for i,(k,_) in enumerate(N):
        r=R["SQ1"][l]["rankings"][k]; v=r["auroc"]; lo,hi=r["auroc_ci"]; x=i+(j-.5)*.3; a.errorbar(x,v,[[v-lo],[hi-v]],ecolor=c,**EB); a.plot(x,v,m,ms=6.5,mfc=face,mec=c,mew=1.4,zorder=3,label=t if i==0 else None); rows[i]+=["%.3f"%q for q in(v,lo,hi)]
a.set_xlim(-.75,6.6); a.set_ylim(0,1.2); a.text(-.71,.51,"Chance",ha="left",va="bottom",fontsize=8); a.set_xticks(range(7)); a.set_xticklabels([n.replace(" + "," +\n").replace(" rating","\nrating") for _,n in N]); a.set_xlabel("Ranking",fontweight="bold",fontsize=10); a.set_ylabel("AUROC",fontweight="bold",fontsize=10)
a.legend(loc="upper center",ncol=2,frameon=False,handletextpad=.3,columnspacing=2); f.subplots_adjust(left=.085,right=.985,top=.975,bottom=.18)
save(f,"fig1_heldout_auroc",["Ranking"]+[f"{p} {q}" for p in("KEV","KEV or PoC") for q in("AUROC","95% CI low","95% CI high")],rows)
# Figure 2
def auc(a,b): return sum((x>y)+.5*(x==y) for x in a for y in b)/len(a)/len(b)
P=[("Up to June 2025",lambda d:d<=MEM_END),("July 2025 to June 2026",lambda d:MEM_END<d<HELD),("From July 2026",lambda d:d>=HELD)]
f,ax=plt.subplots(figsize=(7,3.9)); frame(ax); ax.set_ylim(0,1.2); rows=[[l] for l,_ in P]
for j,(m,c,k,t) in enumerate((("claude-haiku-5-5",BL,"o","Claude Haiku 5.5"),("claude-sonnet-5-5",OR,"s","Claude Sonnet 5.5"))):
    D=collections.defaultdict(list)
    for r in map(json.loads,open("number_only/probe.jsonl")):
        if r["model"]==m: [D[x].append(v) for x,v in r["ratings"].items()]
    D={x:st.mean(v) for x,v in D.items()}; n=[]
    for i,(l,g) in enumerate(P):
        p=[x for x in D if x in K and g(K[x])]; a=[D[x] for x in p]; yr={x[:8] for x in p}; b=[D[x] for x in D if x not in K and x[:8] in yr]; rr=random.Random(0); B=sorted(auc(rr.choices(a,k=len(a)),rr.choices(b,k=len(b))) for _ in range(500))
        x=i+(j-.5)*.24; v=auc(a,b); lo,hi=B[12],B[487]; n.append(len(a)); ax.errorbar(x,v,[[v-lo],[hi-v]],ecolor=c,**EB); ax.plot(x,v,k,ms=7.5,color=c,mec="black",mew=.9,zorder=3,label=t if i==0 else None)
        ax.annotate("%.2f"%v,(x,v),xytext=(-9 if j==0 else 9,0),textcoords="offset points",ha="right" if j==0 else "left",va="center",fontsize=9); rows[i]+=["%.3f"%q for q in(v,lo,hi)]
ax.axvline(1.5,color="black",lw=1,ls=":"); ax.text(1.53,.03,"After both models’ training cutoff",fontsize=8,va="bottom"); ax.text(-.48,.51,"Chance",fontsize=8,va="bottom")
ax.set_xlim(-.5,2.5); ax.set_xticks(range(3)); ax.set_xticklabels([f"{l}\n({q} KEV entries)" for (l,_),q in zip(P,n)]); ax.set_xlabel("Date CISA added the CVE to KEV",fontweight="bold",fontsize=10); ax.set_ylabel("AUROC from the CVE number alone",fontweight="bold",fontsize=10)
ax.legend(loc="upper right",frameon=False,handletextpad=.3); f.subplots_adjust(left=.085,right=.985,top=.975,bottom=.18)
save(f,"fig2_number_only_recall",["Date added to KEV"]+[f"{p} {q}" for p in("Haiku","Sonnet") for q in("AUROC","95% CI low","95% CI high")],rows)
