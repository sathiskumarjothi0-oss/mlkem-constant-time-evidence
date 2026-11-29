import csv, gzip, os, sys, numpy as np, matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib import font_manager as fm
for f in ["/usr/share/fonts/opentype/inter/Inter-Regular.otf","/usr/share/fonts/opentype/inter/Inter-SemiBold.otf"]: fm.fontManager.addfont(f)
BG="#0b1220"; FG="#e2e8f0"; MUTED="#94a3b8"; CY="#38bdf8"; AM="#f59e0b"; RD="#f87171"; GR="#4ade80"; GRID="#1e293b"
plt.rcParams.update({"font.family":"Inter","font.size":22,"axes.facecolor":BG,"figure.facecolor":BG,"axes.edgecolor":"#334155",
 "axes.labelcolor":MUTED,"xtick.color":MUTED,"ytick.color":MUTED,"text.color":FG,"axes.grid":True,"axes.axisbelow":True,"grid.color":GRID,"axes.spines.top":False,"axes.spines.right":False})
ROOT=os.path.join(os.path.dirname(os.path.abspath(__file__)),"..")
E=os.path.join(ROOT,"results")+"/"
OUT=os.path.join(ROOT,"figures")+"/"
def save(fig,name): fig.savefig(OUT+name,dpi=100,facecolor=BG); plt.close(fig)

# 1. DIV latency
r=list(csv.DictReader(open(E+"div_latency.csv")))
x=[int(a["dividend"]) for a in r if a["kind"]=="r32"]; y=[int(a["cycles_per_64"])/64 for a in r if a["kind"]=="r32"]
b=[int(a["dividend"]) for a in r if a["kind"]=="r64"]; yb=[int(a["cycles_per_64"])/64 for a in r if a["kind"]=="r64"]
fig,ax=plt.subplots(1,2,figsize=(16.4,6.6),gridspec_kw={"width_ratios":[1.6,1]})
ax[0].scatter(x,y,s=14,color=CY); ax[0].set_ylim(0,14); ax[0].set_xlabel("dividend  (2t + 1664,  t = 0 … 3328)"); ax[0].set_ylabel("TSC ticks per iteration")
ax[0].set_title("32-bit IDIV by 3329: every Kyber dividend",color=FG,fontsize=24,loc="left",pad=14)
ax[1].plot(b,yb,color=AM,lw=3,marker="o",ms=5); ax[1].set_ylim(0,14); ax[1].set_xlabel("dividend bit-length"); 
ax[1].set_title("64-bit IDIV: operand size sweep",color=FG,fontsize=24,loc="left",pad=14)
fig.tight_layout(); save(fig,"div_latency.png")

# 2. histograms
def load(fn):
    c=[];t=[]
    for row in csv.DictReader(gzip.open(E+"samples/"+fn,"rt")): c.append(int(row["class"])); t.append(int(row["cycles"]))
    c=np.array(c); t=np.array(t); thr=np.percentile(t,90); return t[(c==0)&(t<=thr)], t[(c==1)&(t<=thr)]
def hist(fn,name,title):
    a,b=load(fn); lo=min(np.percentile(a,0.5),np.percentile(b,0.5)); hi=max(np.percentile(a,99.5),np.percentile(b,99.5))
    bins=np.linspace(lo,hi,90)
    fig,ax=plt.subplots(figsize=(16.4,6.4))
    ax.hist(a,bins=bins,color=CY,alpha=.65,label="fixed ciphertext"); ax.hist(b,bins=bins,color=AM,alpha=.65,label="random ciphertexts")
    ax.axvline(a.mean(),color=CY,lw=2,ls="--"); ax.axvline(b.mean(),color=AM,lw=2,ls="--")
    ax.set_xlabel("cycles per decapsulation"); ax.set_ylabel("count"); ax.legend(frameon=False,loc="upper right")
    ax.set_title(title,color=FG,fontsize=24,loc="left",pad=14); fig.tight_layout(); save(fig,name)
hist("samples_kyberslash_gcc_Os.csv.gz","hist_kyberslash.png","KyberSlash binary (gcc -Os, contains IDIV) on this Xeon")
hist("samples_clangover_clang_Os.csv.gz","hist_clangover.png","Clangover binary (clang -Os, pre-fix poly_frommsg)")
hist("samples_fixed_clang_Os.csv.gz","hist_fixed.png","Fixed code (clang -Os)")

# 3. t-values
import re
rows=[l for l in open(E+"dudect_results.txt")]
data={}
for l in rows:
    k=l.split(":")[0].strip(); t=float(re.search(r"t=(-?[\d.]+)",l).group(1)); data.setdefault(k,[]).append(t)
labels={"clangover clang -Os":"Clangover\nclang -Os","fixed clang -Os":"Fixed\nclang -Os","kyberslash gcc -Os":"KyberSlash\ngcc -Os","fixed gcc -Os":"Fixed\ngcc -Os"}
fig,ax=plt.subplots(figsize=(16.4,6.6))
xs=np.arange(len(data)); w=0.25
for i,(k,v) in enumerate(data.items()):
    for j,t in enumerate(v):
        col=RD if abs(t)>4.5 else GR
        ax.bar(i+(j-1)*w,abs(t),w*0.9,color=col)
        ax.text(i+(j-1)*w,abs(t)*1.12 if abs(t)>1 else 1.2,f"{t:.1f}",ha="center",fontsize=17,color=FG)
ax.set_yscale("log"); ax.set_ylim(0.1,900); ax.grid(axis="x",visible=False); ax.axhline(4.5,color=AM,lw=2.5,ls="--"); ax.text(3.45,5.3,"|t| = 4.5 threshold",color=AM,fontsize=19,ha="right")
ax.set_xticks(xs); ax.set_xticklabels([labels[k] for k in data]); ax.set_ylabel("|t|  (log scale)")
ax.set_title("Welch t-statistic, 3 runs × 200,000 decapsulations each",color=FG,fontsize=24,loc="left",pad=14)
fig.tight_layout(); save(fig,"tvalues.png")
print(data)
