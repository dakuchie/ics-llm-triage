"""Figure 3 in the style of an OriginLab Origin column graph: closed frame, inward major and minor ticks, bold axis titles, outlined columns. Also writes the data for import into Origin."""
import json,csv,matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot as plt
from matplotlib.ticker import MultipleLocator
plt.rcParams.update({"font.family":"Arial","font.size":9,"axes.linewidth":1.2,"pdf.fonttype":42,"hatch.linewidth":.7})
R=json.load(open("results/results.json"))["SQ3"]
S=[("CVSS","CVSS"),("SSVC","SSVC"),("EPSS","EPSS"),("Asset-aware CVSS","Asset-aware CVSS"),("Asset-aware EPSS","Asset-aware EPSS"),("claude-haiku-5-5 pipeline","Haiku pipeline"),("claude-sonnet-5-5 pipeline","Sonnet pipeline"),("Best possible","Best possible")]
V=[[100*R[k]["shares"][s]["share"] for s,_ in S] for k in ("SQ3a|budget 5","SQ3b|budget 5")]
f,ax=plt.subplots(1,2,figsize=(7,3.9),sharey=True)
for a,v,t in zip(ax,V,("(a) EPSS-weighted test","(b) Public-evidence test")):
    b=a.bar(range(8),v,width=.68,color=["#a6a6a6"]*5+["#2a78d6","#c8571b","white"],edgecolor="black",linewidth=1,zorder=2); b[7].set_hatch("////")
    [a.text(i,x+1.5,"%.1f"%x,ha="center",va="bottom",fontsize=8) for i,x in enumerate(v)]
    a.set_ylim(0,120); a.set_xlim(-.7,7.7); a.yaxis.set_major_locator(MultipleLocator(20)); a.yaxis.set_minor_locator(MultipleLocator(10))
    a.tick_params(axis="y",which="major",direction="in",length=5,width=1.2,right=True); a.tick_params(axis="y",which="minor",direction="in",length=3,width=1,right=True); a.tick_params(axis="x",direction="in",length=4,width=1.2)
    a.set_xticks(range(8)); a.set_xticklabels([n for _,n in S],rotation=45,ha="right",rotation_mode="anchor"); a.text(.03,.965,t,transform=a.transAxes,va="top",fontsize=9.5,fontweight="bold"); a.set_xlabel("Ranking",fontweight="bold",fontsize=10)
ax[0].set_ylabel("Exposure removed (%)",fontweight="bold",fontsize=10)
f.subplots_adjust(left=.085,right=.99,top=.975,bottom=.33,wspace=.05); f.align_xlabels(ax)
f.savefig("figures/fig3_budget_origin.png",dpi=600,facecolor="white"); f.savefig("figures/fig3_budget_origin.pdf",facecolor="white")
w=csv.writer(open("figures/fig3_origin_data.csv","w",newline="")); w.writerow(["Ranking","EPSS-weighted test (%)","Public-evidence test (%)"]); [w.writerow([n,"%.1f"%x,"%.1f"%y]) for (_,n),x,y in zip(S,*V)]
