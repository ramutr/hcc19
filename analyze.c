/* analyze.c - evidence tests for the hexagonal cipher. Created 14 Dec 2026.
   Statistical checks only (randomness, avalanche, differential bias). */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#define N 19
#define BLOCK 76
static int nb[N][6], deg[N];
static uint32_t rotl(uint32_t v,int r){return v<<r|v>>(32-r);}
static void grid(void){
  int q[N],r[N],n=1; q[0]=r[0]=0;
  int d[6][2]={{1,0},{1,-1},{0,-1},{-1,0},{-1,1},{0,1}};
  for(int k=1;k<=2;k++){int a=-k,b=k;
    for(int s=0;s<6;s++)for(int j=0;j<k;j++){q[n]=a;r[n]=b;n++;a+=d[s][0];b+=d[s][1];}}
  for(int i=0;i<N;i++)for(int s=0;s<6;s++)for(int j=0;j<N;j++)
    if(q[j]==q[i]+d[s][0]&&r[j]==r[i]+d[s][1])nb[i][deg[i]++]=j;
}
static const uint32_t fix[7]={0x243f6a88,0x85a308d3,0x13198a2e,0x03707344,0xa4093822,0x299f31d0,0x082efa98};
/* out = 19 words of keystream; in = key[8] nonce[3] counter */
static void ks(const uint32_t *key,const uint32_t *nonce,uint32_t ctr,int R,uint32_t out[N]){
  static const int rot[4]={16,12,8,7};
  uint32_t x[N],s[N];
  memcpy(x,key,32);memcpy(x+8,nonce,12);x[11]=ctr;memcpy(x+12,fix,28);memcpy(s,x,sizeof x);
  for(int t=0;t<R;t++){x[0]^=t+1;
    for(int i=0;i<N;i++){int p=(i+N-1)%N,m=nb[i][t%deg[i]];if(m==p)m=nb[i][(t+1)%deg[i]];
      x[i]=rotl(x[i]^(x[p]+x[m]),rot[(t+i)%4]);}}
  for(int i=0;i<N;i++)out[i]=x[i]+s[i];
}
static uint64_t st[2]={0x9e3779b97f4a7c15,0xd1b54a32d192ed03};
static uint64_t rnd(void){uint64_t a=st[0],b=st[1];st[0]=b;a^=a<<23;st[1]=a^b^(a>>18)^(b>>5);return st[1]+b;}
static void rk(uint32_t *k,int n){for(int i=0;i<n;i++)k[i]=(uint32_t)rnd();}

int main(int argc,char**argv){
  grid();
  int rl[]={1,2,3,4,5,6,8,10,12,20};
  printf("rounds | keystream: monobit z, byte chi2 (255 dof ~ 255+-23) | worst bit bias (z-score) for input differences\n");
  printf("       |                                                    | key-bit  nonce-bit  counter-bit\n");
  for(int ri=0;ri<10;ri++){int R=rl[ri];
    /* 1. keystream statistics: 4 MB, counters 0.. */
    uint32_t key[8],nonce[3],o[N]; rk(key,8);rk(nonce,3);
    size_t bytes=4u<<20; uint8_t *buf=malloc(bytes+BLOCK);
    for(size_t off=0,c=0;off<bytes;off+=BLOCK,c++){ks(key,nonce,(uint32_t)c,R,o);memcpy(buf+off,o,BLOCK);}
    double ones=0;long cnt[256]={0};
    for(size_t i=0;i<bytes;i++){ones+=__builtin_popcount(buf[i]);cnt[buf[i]]++;}
    double z=(ones-bytes*4.0)/sqrt(bytes*2.0);
    double chi=0,e=bytes/256.0;for(int i=0;i<256;i++)chi+=(cnt[i]-e)*(cnt[i]-e)/e;
    free(buf);
    /* 2. differential bias: flip one input bit, XOR of outputs, per output bit count of 1s.
          For a good cipher every output bit flips with p=0.5 (z within ~4.5). */
    double worst[3];
    for(int kind=0;kind<3;kind++){
      int nbits=kind==0?256:kind==1?96:32; int T=20000; double w=0;
      for(int b=0;b<nbits;b++){
        static int hit[N*32];memset(hit,0,sizeof hit);
        for(int t=0;t<T;t++){
          uint32_t k1[8],n1[3],c1,k2[8],n2[3],c2,a[N],bb[N];
          rk(k1,8);rk(n1,3);c1=(uint32_t)rnd();
          memcpy(k2,k1,32);memcpy(n2,n1,12);c2=c1;
          if(kind==0)k2[b/32]^=1u<<(b%32); else if(kind==1)n2[b/32]^=1u<<(b%32); else c2^=1u<<b;
          ks(k1,n1,c1,R,a);ks(k2,n2,c2,R,bb);
          for(int i=0;i<N;i++){uint32_t d=a[i]^bb[i];for(int j=0;j<32;j++)hit[i*32+j]+=(d>>j)&1;}
        }
        for(int j=0;j<N*32;j++){double zz=fabs((hit[j]-T*0.5)/sqrt(T*0.25));if(zz>w)w=zz;}
      }
      worst[kind]=w;
    }
    printf("%6d | z=%+5.2f  chi2=%6.1f                              | %7.1f  %9.1f  %11.1f\n",R,z,chi,worst[0],worst[1],worst[2]);
    fflush(stdout);
  }
  printf("\nBias z-scores: with 256+96+32 input bits x 608 output bits (~234k cells) pure noise gives a worst case near 4.9.\n");
}
