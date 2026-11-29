import sys
base=int(sys.argv[3],16); tau=int(sys.argv[4]); acc=[]
for l in open(sys.argv[1]):
    if l[:2] in (' L',' S',' M'):
        a=int(l[3:l.index(',')],16)
        if base<=a<base+1024: acc.append((l[1],(a-base)//4))
last=max(k for k,(t,_) in enumerate(acc) if t=='S'); acc=acc[:last+1]
c_out=list(map(int,open(sys.argv[2]).read().split('\n')[1].split()))
i0=256-tau; loop=[x for x in acc if not (x[0]=='S' and x[1]<i0 and False)]
# after the zeroing stores, the loop does: load c[b], store c[i], store c[b]
z=256; body=acc[-3*tau:]
bs=[x for t,x in body if t=='L']
ok_shape=[t for t,_ in body]==['L','S','S']*tau and all(body[3*k+1][1]==i0+k and body[3*k+2][1]==body[3*k][1] for k in range(tau))
c=[0]*256
for k,i in enumerate(range(i0,256)): b=bs[k]; c[i]=c[b]; c[b]=1
print('loop shape load c[b], store c[i], store c[b] for every step:',ok_shape)
print('support from trace-derived b == support of real output:',[j for j in range(256) if c[j]]==[j for j in range(256) if c_out[j]])
print('distinct 64-byte lines touched by secret-indexed accesses:',len({b//16 for b in bs}))
