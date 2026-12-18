/* Quring epoch DAG generator (Ethash spec, clean-room from qam_node
 * consensus/ethash.py reference). Usage: dag-gen <out.bin> [threads]
 * Epoch 0 only (M1 miner scope). Apache-2.0. */
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
/* MSVC has no pthread.h: run single-threaded (worker() called inline). */
typedef int pthread_mutex_t;
#define PTHREAD_MUTEX_INITIALIZER 0
#define pthread_mutex_lock(x) ((void)0)
#define pthread_mutex_unlock(x) ((void)0)
#else
#include <pthread.h>
#endif

/* ---- Keccak-f[1600] sponge, rate 576 bits (Keccak-512, pad 0x01) ---- */
static const uint64_t RC[24] = {
 0x0000000000000001ULL,0x0000000000008082ULL,0x800000000000808aULL,
 0x8000000080008000ULL,0x000000000000808bULL,0x0000000080000001ULL,
 0x8000000080008081ULL,0x8000000000008009ULL,0x000000000000008aULL,
 0x0000000000000088ULL,0x0000000080008009ULL,0x000000008000000aULL,
 0x000000008000808bULL,0x800000000000008bULL,0x8000000000008089ULL,
 0x8000000000008003ULL,0x8000000000008002ULL,0x8000000000000080ULL,
 0x000000000000800aULL,0x800000008000000aULL,0x8000000080008081ULL,
 0x8000000000008080ULL,0x0000000080000001ULL,0x8000000080008008ULL};
static const int RHO[25] = {0,1,62,28,27,36,44,6,55,20,3,10,43,25,39,
                            41,45,15,21,8,18,2,61,56,14};
static const int PI[25] = {0,10,20,5,15,16,1,11,21,6,7,17,2,12,22,
                           23,8,18,3,13,14,24,9,19,4};
static uint64_t rol(uint64_t x, int n){ return n ? (x<<n)|(x>>(64-n)) : x; }
static void keccak_f(uint64_t s[25]){
  for(int round=0; round<24; round++){
    uint64_t c[5], d[5], b[25];
    for(int x=0;x<5;x++) c[x]=s[x]^s[x+5]^s[x+10]^s[x+15]^s[x+20];
    for(int x=0;x<5;x++) d[x]=c[(x+4)%5]^rol(c[(x+1)%5],1);
    for(int i=0;i<25;i++) s[i]^=d[i%5];
    for(int i=0;i<25;i++) b[PI[i]]=rol(s[i],RHO[i]);
    for(int y=0;y<5;y++) for(int x=0;x<5;x++)
      s[x+5*y]=b[x+5*y]^((~b[(x+1)%5+5*y])&b[(x+2)%5+5*y]);
    s[0]^=RC[round];
  }
}
static void keccak512(const uint8_t *in, size_t len, uint8_t out[64]){
  uint64_t s[25]={0}; const size_t rate=72;
  size_t off=0;
  while(len-off>=rate){
    for(size_t i=0;i<rate;i++) s[i/8]^=(uint64_t)in[off+i]<<((i%8)*8);
    keccak_f(s); off+=rate;
  }
  size_t rem=len-off;
  for(size_t i=0;i<rem;i++) s[i/8]^=(uint64_t)in[off+i]<<((i%8)*8);
  s[rem/8]^=(uint64_t)0x01<<((rem%8)*8);
  s[(rate-1)/8]^=(uint64_t)0x80<<(((rate-1)%8)*8);
  keccak_f(s);
  for(int i=0;i<64;i++) out[i]=(uint8_t)(s[i/8]>>((i%8)*8));
}

/* ---- Ethash epoch 0 ---- */
#define NODE 64
static uint32_t fnv(uint32_t a, uint32_t b){ return (a*0x01000193u)^b; }
static int is_prime(uint32_t n){
  if(n<2) return 0;
  for(uint32_t i=2;(uint64_t)i*i<=n;i++) if(n%i==0) return 0;
  return 1;
}
static uint32_t largest_prime_leq(uint32_t n){ while(!is_prime(n)) n--; return n; }

static uint8_t *cache; static uint32_t n_cache, n_dag;
static FILE *outf; static uint32_t next_idx; static pthread_mutex_t lock=PTHREAD_MUTEX_INITIALIZER;

static void dag_item(uint32_t idx, uint8_t out[NODE]){
  uint8_t ret[NODE];
  memcpy(ret, cache+(size_t)(idx%n_cache)*NODE, NODE);
  uint32_t w0; memcpy(&w0,ret,4); w0^=idx; memcpy(ret,&w0,4);
  keccak512(ret,NODE,ret);
  uint32_t words[16]; memcpy(words,ret,NODE);
  for(int i=0;i<256;i++){
    uint32_t parent=fnv(idx^(uint32_t)i, words[i%16])%n_cache;
    uint32_t pw[16]; memcpy(pw, cache+(size_t)parent*NODE, NODE);
    for(int w=0;w<16;w++) words[w]=fnv(words[w],pw[w]);
  }
  keccak512((uint8_t*)words,NODE,out);
}
static void *worker(void *arg){
  (void)arg; uint8_t buf[NODE*4096];
  for(;;){
    pthread_mutex_lock(&lock);
    uint32_t start=next_idx; next_idx+=4096;
    pthread_mutex_unlock(&lock);
    if(start>=n_dag) return NULL;
    uint32_t count = n_dag-start<4096 ? n_dag-start : 4096;
    for(uint32_t i=0;i<count;i++) dag_item(start+i, buf+i*NODE);
    pthread_mutex_lock(&lock);
    fseek(outf,(long)start*NODE,SEEK_SET);
    fwrite(buf,NODE,count,outf);
    if((start/4096)%64==0){ printf("\rDAG %u/%u (%u%%)",start,n_dag,start*100/n_dag); fflush(stdout); }
    pthread_mutex_unlock(&lock);
  }
}
int main(int argc,char**argv){
  if(argc<2){ fprintf(stderr,"usage: dag-gen <out.bin> [threads]\n"); return 2; }
  int threads = argc>2 ? atoi(argv[2]) : 8;
  if(threads<1) threads=1; if(threads>64) threads=64;
  n_cache = largest_prime_leq((1u<<24)/64);
  n_dag = largest_prime_leq((1u<<30)/128)*2; /* datasize/64 */
  printf("cache nodes=%u dag nodes=%u bytes=%llu threads=%d\n",
         n_cache,n_dag,(unsigned long long)n_dag*NODE,threads);
  cache=malloc((size_t)n_cache*NODE);
  uint8_t seed[32]={0};
  keccak512(seed,32,cache);
  for(uint32_t i=1;i<n_cache;i++) keccak512(cache+(size_t)(i-1)*NODE,NODE,cache+(size_t)i*NODE);
  for(int round=0;round<3;round++)
    for(uint32_t i=0;i<n_cache;i++){
      uint32_t idx; memcpy(&idx,cache+(size_t)i*NODE,4); idx%=n_cache;
      uint8_t data[NODE];
      const uint8_t *a=cache+(size_t)((n_cache-1+i)%n_cache)*NODE;
      const uint8_t *b=cache+(size_t)idx*NODE;
      for(int j=0;j<NODE;j++) data[j]=a[j]^b[j];
      keccak512(data,NODE,cache+(size_t)i*NODE);
    }
  char tmp[4096]; snprintf(tmp,sizeof tmp,"%s.tmp",argv[1]);
  outf=fopen(tmp,"wb"); if(!outf){ perror("fopen"); return 1; }
#ifdef _WIN32
  (void)threads; worker(NULL);
#else
  pthread_t th[64];
  for(int i=0;i<threads;i++) pthread_create(&th[i],NULL,worker,NULL);
  for(int i=0;i<threads;i++) pthread_join(th[i],NULL);
#endif
  fclose(outf);
  if(rename(tmp,argv[1])!=0){ perror("rename"); return 1; }
  printf("\rDAG done: %s %llu bytes\n",argv[1],(unsigned long long)n_dag*NODE);
  return 0;
}
