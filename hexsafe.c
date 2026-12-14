/* hexsafe.c - password file encryption tool.  Created: 14 Dec 2026, DATADOCTORZ.

   Layers (outside to inside):
     [optional, --hex]  hexagonal chain cipher (experimental, own key)   <- SoftGPU
     AES-256-GCM, 1 MiB chunks, every chunk authenticated (libsodium)
     Argon2id password hashing (libsodium)
   The hexagonal layer is only an EXTRA layer.  If it were weak, the AES-256-GCM
   layer inside still protects the data and still detects any change.

   Build (plain C, no SoftGPU):
     gcc -O2 -Wall hexsafe.c -o hexsafe -lsodium
   Build with SoftGPU (S = folder holding softgpu.h and libsoftgpu.so):
     gcc -O3 -march=native -Wall -DUSE_SOFTGPU hexsafe.c -o hexsafe -I"$S" -L"$S" \
         -lsoftgpu -lsodium -pthread -Wl,-rpath,"$S"

   Use:   ./hexsafe enc [--hex] IN OUT       asks for the password twice
          ./hexsafe dec IN OUT               asks for the password
          add --pass-stdin to read the password from standard input (scripts, tests)

   File:  "HXS1" flags(1) ops(8) mem(8) salt(16) aesNoncePrefix(4) hexNonce(8)  = 49 byte header
          then chunks of [ciphertext + 16 byte tag], 1 MiB of data per chunk.
   The header is authenticated in every chunk; the last chunk is marked in the
   authenticated data, so cutting the end off a file is detected.            */
#define _DEFAULT_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>
#include <sodium.h>
#if defined(__x86_64__) || defined(__i386__)
#include <emmintrin.h>
#endif
#ifdef USE_SOFTGPU
#include "softgpu.h"
#endif

#define CHUNK   (1u<<20)
#define TAG     crypto_aead_aes256gcm_ABYTES        /* 16 */
#define HDR     49
#define MINPASS 12
#define MAXMEM  ((uint64_t)1<<30)                  /* refuse absurd Argon2 settings in a hostile header */
#define MAXOPS  20
#define F_HEX   1

/* ------------------------------------------------------------------ */
/* wiping: zero, then push the cache lines out of the CPU cache          */
static void wipe(void *p,size_t n){
  if(!p||!n)return;
  sodium_memzero(p,n);
#if defined(__x86_64__) || defined(__i386__)
  for(uintptr_t a=(uintptr_t)p&~(uintptr_t)63;a<(uintptr_t)p+n;a+=64)_mm_clflush((const void*)a);
  _mm_mfence();
#endif
}
static __attribute__((noinline)) void wipe_stack(void){ uint8_t a[16384]; wipe(a,sizeof a); }

static uint8_t master[32], aeskey[32]; static uint32_t hexkey[8];
static uint8_t *ibuf,*obuf; static char pw[1024], pw2[1024];
static void cleanup(void){
  wipe(master,sizeof master); wipe(aeskey,sizeof aeskey); wipe(hexkey,sizeof hexkey);
  wipe(pw,sizeof pw); wipe(pw2,sizeof pw2);
  wipe(ibuf,CHUNK+TAG+1); wipe(obuf,CHUNK+TAG+1); wipe_stack();
}
static int fail(const char *m){ fprintf(stderr,"error: %s\n",m); return 1; }

/* ------------------------------------------------------------------ */
/* hexagonal chain cipher: 19 cells, 20 rounds, add/rotate/xor only      */
#define N 19
#define ROUNDS 20
#define BLOCK (N*4)
#define LANES 8
typedef uint32_t vec __attribute__((vector_size(LANES*4)));
static int nb[N][6], deg[N];
static void grid(void){
  int q[N],r[N],n=1; q[0]=r[0]=0;
  int d[6][2]={{1,0},{1,-1},{0,-1},{-1,0},{-1,1},{0,1}};
  for(int k=1;k<=2;k++){int a=-k,b=k;
    for(int s=0;s<6;s++)for(int j=0;j<k;j++){q[n]=a;r[n]=b;n++;a+=d[s][0];b+=d[s][1];}}
  for(int i=0;i<N;i++)for(int s=0;s<6;s++)for(int j=0;j<N;j++)
    if(q[j]==q[i]+d[s][0]&&r[j]==r[i]+d[s][1])nb[i][deg[i]++]=j;
}
typedef struct{const uint32_t *key; uint32_t nonce[3]; uint8_t *p; size_t n;}job_t;

static void hex_kernel(uint32_t core,uint32_t warp,size_t off,size_t cnt,void *u){
  static const int rot[4]={16,12,8,7};
  static const uint32_t fix[7]={0x243f6a88,0x85a308d3,0x13198a2e,
                                0x03707344,0xa4093822,0x299f31d0,0x082efa98};
  const job_t *j=u; (void)core; (void)warp;
  vec x[N],s[N]; uint32_t o[N][LANES]; uint8_t ks[BLOCK];
  for(size_t done=0;done<cnt;done+=LANES){
    size_t first=off+done;
    for(int i=0;i<N;i++){
      uint32_t w=i<8?j->key[i]:i<11?j->nonce[i-8]:i==11?0:fix[i-12];
      for(int l=0;l<LANES;l++)x[i][l]=w;
    }
    for(int l=0;l<LANES;l++)x[11][l]=(uint32_t)(first+l);
    memcpy(s,x,sizeof x);
    for(int t=0;t<ROUNDS;t++){
      x[0]^=(uint32_t)t+1;
      for(int i=0;i<N;i++){
        int p=(i+N-1)%N, m=nb[i][t%deg[i]];
        if(m==p) m=nb[i][(t+1)%deg[i]];
        vec v=x[i]^(x[p]+x[m]); int r=(t+i)%4==0?16:(t+i)%4==1?12:(t+i)%4==2?8:7; (void)rot;
        x[i]=v<<r|v>>(32-r);
      }
    }
    for(int i=0;i<N;i++){vec v=x[i]+s[i]; memcpy(o[i],&v,sizeof v);}
    for(int l=0;l<LANES&&done+l<cnt;l++){
      size_t at=(first+l)*BLOCK;
      for(int i=0;i<N;i++)memcpy(ks+4*i,&o[i][l],4);          /* x86 byte order */
      for(size_t k=0;k<BLOCK&&at+k<j->n;k++)j->p[at+k]^=ks[k];
    }
  }
  wipe(x,sizeof x); wipe(s,sizeof s); wipe(o,sizeof o); wipe(ks,sizeof ks);
  wipe_stack();
}

#ifdef USE_SOFTGPU
static sgpu_device_t *dev;
static int hex_start(void){
  long c=sysconf(_SC_NPROCESSORS_ONLN); if(c<1)c=1; if(c>SGPU_MAX_CORES)c=SGPU_MAX_CORES;
  sgpu_set_cores((int)c,4);
  return sgpu_device_create(&dev)!=SGPU_OK;
}
static void hex_stop(void){ if(dev)sgpu_device_destroy(dev); dev=NULL; }
static int hex_xor(job_t *j){
  sgpu_dispatch_t d={hex_kernel,j,(j->n+BLOCK-1)/BLOCK,0};
  sgpu_result_t r=sgpu_dispatch(dev,&d); if(r==SGPU_OK)r=sgpu_sync(dev);
  return r!=SGPU_OK;
}
#else
static int hex_start(void){ return 0; }
static void hex_stop(void){}
static int hex_xor(job_t *j){ hex_kernel(0,0,0,(j->n+BLOCK-1)/BLOCK,j); return 0; }
#endif

/* XOR the hexagonal keystream over one chunk; each chunk uses its own nonce word */
static int hex_layer(const uint8_t hn[8],uint32_t chunk_idx,uint8_t *p,size_t n){
  if(!n)return 0;
  job_t j; j.key=hexkey; memcpy(&j.nonce[0],hn,4); memcpy(&j.nonce[1],hn+4,4); j.nonce[2]=chunk_idx;
  j.p=p; j.n=n;
  int r=hex_xor(&j); wipe(&j,sizeof j); return r;
}

/* ------------------------------------------------------------------ */
static int read_password(char *out,size_t cap,const char *prompt,int from_stdin){
  if(from_stdin){
    if(!fgets(out,(int)cap,stdin))return 1;
  }else{
    FILE *t=fopen("/dev/tty","r+"); if(!t)return 1;
    struct termios o,q; tcgetattr(fileno(t),&o); q=o; q.c_lflag&=~(tcflag_t)ECHO; tcsetattr(fileno(t),TCSAFLUSH,&q);
    fputs(prompt,t); fflush(t);
    char *r=fgets(out,(int)cap,t);
    tcsetattr(fileno(t),TCSAFLUSH,&o); fputs("\n",t); fclose(t);
    if(!r)return 1;
  }
  size_t l=strlen(out); while(l&&(out[l-1]=='\n'||out[l-1]=='\r'))out[--l]=0;
  return 0;
}

static void put64(uint8_t *p,uint64_t v){for(int i=0;i<8;i++)p[i]=(uint8_t)(v>>(8*i));}
static uint64_t get64(const uint8_t *p){uint64_t v=0;for(int i=0;i<8;i++)v|=(uint64_t)p[i]<<(8*i);return v;}

static int derive(const uint8_t *hdr){
  uint64_t ops=get64(hdr+5), mem=get64(hdr+13);
  if(ops<1||ops>MAXOPS||mem<crypto_pwhash_MEMLIMIT_MIN||mem>MAXMEM)return fail("bad or unsafe password settings in file");
  if(crypto_pwhash(master,32,pw,strlen(pw),hdr+21,ops,(size_t)mem,crypto_pwhash_ALG_ARGON2ID13)!=0)
    return fail("not enough memory for password hashing");
  crypto_kdf_derive_from_key(aeskey,32,1,"HEXSAFE1",master);
  uint8_t hk[32]; crypto_kdf_derive_from_key(hk,32,2,"HEXSAFE1",master);
  memcpy(hexkey,hk,32); wipe(hk,32); wipe(master,sizeof master);
  return 0;
}

static void make_nonce(uint8_t n[12],const uint8_t *prefix,uint64_t idx){
  memcpy(n,prefix,4); for(int i=0;i<8;i++)n[4+i]=(uint8_t)(idx>>(8*i));
}

/* read up to n bytes; sets *eof when nothing more follows */
static size_t rd(FILE *f,uint8_t *b,size_t n,int *eof){
  size_t got=fread(b,1,n,f); int c=fgetc(f);
  if(c==EOF)*eof=1; else{ungetc(c,f);*eof=0;}
  return got;
}

int main(int argc,char **argv){
  int hex=0,stdin_pw=0,k=1; const char *mode=NULL,*in=NULL,*out=NULL;
  for(;k<argc;k++){
    if(!strcmp(argv[k],"--hex"))hex=1;
    else if(!strcmp(argv[k],"--pass-stdin"))stdin_pw=1;
    else if(!mode)mode=argv[k]; else if(!in)in=argv[k]; else if(!out)out=argv[k]; else mode=NULL;
  }
  int enc=mode&&!strcmp(mode,"enc"), dec=mode&&!strcmp(mode,"dec");
  if(!(enc||dec)||!in||!out||(dec&&hex))
    return fail("use: hexsafe enc [--hex] IN OUT   |   hexsafe dec IN OUT   (add --pass-stdin to read the password from stdin)");
  if(sodium_init()<0)return fail("cannot start libsodium");
  if(!crypto_aead_aes256gcm_is_available())return fail("this CPU has no AES instructions; AES-256-GCM unavailable");
  atexit(cleanup);
  ibuf=sodium_malloc(CHUNK+TAG+1); obuf=sodium_malloc(CHUNK+TAG+1);
  if(!ibuf||!obuf)return fail("out of memory");
  grid();

  FILE *f=fopen(in,"rb"); if(!f)return fail("cannot open input file");
  uint8_t hdr[HDR]; int eof;

  if(enc){
    if(read_password(pw,sizeof pw,"New password: ",stdin_pw))return fail("cannot read password");
    if(strlen(pw)<MINPASS){fprintf(stderr,"error: password must be at least %d characters (a long phrase of words is best)\n",MINPASS);return 1;}
    if(!stdin_pw){ if(read_password(pw2,sizeof pw2,"Repeat password: ",0)||strcmp(pw,pw2))return fail("passwords do not match"); }
    memcpy(hdr,"HXS1",4); hdr[4]=hex?F_HEX:0;
    put64(hdr+5,crypto_pwhash_OPSLIMIT_MODERATE); put64(hdr+13,crypto_pwhash_MEMLIMIT_MODERATE);
    randombytes_buf(hdr+21,16); randombytes_buf(hdr+37,4); randombytes_buf(hdr+41,8);
  }else{
    if(fread(hdr,1,HDR,f)!=HDR||memcmp(hdr,"HXS1",4)||(hdr[4]&~F_HEX))return fail("input is not a hexsafe file");
    if(read_password(pw,sizeof pw,"Password: ",stdin_pw))return fail("cannot read password");
    hex=hdr[4]&F_HEX;
  }
  fprintf(stderr,"deriving key (Argon2id, uses about 256 MiB for a moment)...\n");
  if(derive(hdr))return 1;
  wipe(pw,sizeof pw); wipe(pw2,sizeof pw2);
  if(hex&&hex_start())return fail("SoftGPU could not start");

  FILE *o=fopen(out,"wbx"); if(!o)return fail("cannot create output file (does it exist already?)");
  int bad=0; uint64_t idx=0; uint8_t nonce[12];

  if(enc){
    bad|=fwrite(hdr,1,HDR,o)!=HDR;
    do{
      size_t n=rd(f,ibuf,CHUNK,&eof); unsigned long long clen;
      uint8_t ad[HDR+1]; memcpy(ad,hdr,HDR); ad[HDR]=eof?1:0;
      make_nonce(nonce,hdr+37,idx);
      crypto_aead_aes256gcm_encrypt(obuf,&clen,ibuf,n,ad,sizeof ad,NULL,nonce,aeskey);
      if(hex&&hex_layer(hdr+41,(uint32_t)idx,obuf,(size_t)clen)){bad=2;break;}
      bad|=fwrite(obuf,1,(size_t)clen,o)!=clen;
      idx++;
      if(idx>UINT32_MAX){bad=3;break;}
    }while(!eof&&!bad);
  }else{
    do{
      size_t n=rd(f,ibuf,CHUNK+TAG,&eof); unsigned long long plen;
      if(n<TAG){bad=4;break;}
      if(!eof&&n<CHUNK+TAG){bad=4;break;}
      uint8_t ad[HDR+1]; memcpy(ad,hdr,HDR); ad[HDR]=eof?1:0;
      if(hex&&hex_layer(hdr+41,(uint32_t)idx,ibuf,n)){bad=2;break;}
      make_nonce(nonce,hdr+37,idx);
      if(crypto_aead_aes256gcm_decrypt(obuf,&plen,NULL,ibuf,n,ad,sizeof ad,nonce,aeskey)!=0){bad=5;break;}
      bad|=fwrite(obuf,1,(size_t)plen,o)!=plen;
      idx++;
    }while(!eof&&!bad);
  }
  fclose(f); bad|=fclose(o)!=0; hex_stop();
  if(bad){
    remove(out);                                  /* our own half-written output */
    return fail(bad==5?"REJECTED: wrong password, or the file was changed or cut short":
                bad==4?"REJECTED: file is damaged or cut short":
                bad==3?"file too large":bad==2?"hexagonal layer failed":"write failed");
  }
  return 0;
}
