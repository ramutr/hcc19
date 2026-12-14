# hcc19_ref.py - reference implementation of HCC-19 (Hexagonal Chain Cipher). DATADOCTORZ, created 14 Dec 2026.
# EXPERIMENTAL. No independent security analysis. See README.md.
import struct
M=0xffffffff
def rotl(v,r): return ((v<<r)|(v>>(32-r)))&M
D=[(1,0),(1,-1),(0,-1),(-1,0),(-1,1),(0,1)]
def cells():
    c=[(0,0)]
    for k in (1,2):
        a,b=-k,k
        for s in range(6):
            for _ in range(k):
                c.append((a,b)); a+=D[s][0]; b+=D[s][1]
    return c
CELLS=cells()
NB=[[CELLS.index((q+dq,r+dr)) for dq,dr in D if (q+dq,r+dr) in CELLS] for q,r in CELLS]
FIX=[0x243f6a88,0x85a308d3,0x13198a2e,0x03707344,0xa4093822,0x299f31d0,0x082efa98]
ROT=[16,12,8,7]
def block(key,nonce,ctr,rounds=20):
    x=list(key)+list(nonce)+[ctr]+FIX
    s=x[:]
    for t in range(rounds):
        x[0]^=(t+1)
        for i in range(19):
            p=(i+18)%19
            m=NB[i][t%len(NB[i])]
            if m==p: m=NB[i][(t+1)%len(NB[i])]
            x[i]=rotl(x[i]^((x[p]+x[m])&M),ROT[(t+i)%4])
    out=[(x[i]+s[i])&M for i in range(19)]
    return struct.pack('<19I',*out)
if __name__=='__main__':
    print("CELLS",CELLS); print("NB",NB)
