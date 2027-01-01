/* host-test driver for device_auth.c.
 * argv: seed mode beacon
 *   mode   = testrng | norng | default (whatever random_source() picks)
 *   beacon = 40 hex chars (the 20-byte epoch beacon) | none (NULL beacon)
 * Builds MSG_1 twice under that beacon, then processes one MSG_2 (hex) per
 * stdin line against the second MSG_1's state. */
#include "device_auth.h"
#include "os/net/security/micro-ecc/uECC.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static uint64_t s;
static int rng(uint8_t *d, unsigned n){ for(unsigned i=0;i<n;i++){ s=s*6364136223846793005ULL+1442695040888963407ULL; d[i]=(uint8_t)(s>>56);} return 1; }
static void hex(const char*l,const uint8_t*b,size_t n){printf("%s ",l);for(size_t i=0;i<n;i++)printf("%02x",b[i]);printf("\n");fflush(stdout);}
static int unhex(const char*h,uint8_t*out,size_t max){ size_t L=strlen(h); if(L%2||L/2>max) return -1;
  for(size_t i=0;i<L/2;i++){unsigned v; if(sscanf(h+2*i,"%02x",&v)!=1) return -1; out[i]=(uint8_t)v;} return (int)(L/2); }
int main(int argc,char**argv){
  device_auth_state_t st; uint8_t m1[256], m2[512], key[16], beacon[AUTH_BEACON_LEN]; char line[2048];
  const uint8_t *bp = NULL;
  if(argc!=4){ fprintf(stderr,"usage: seed mode beacon\n"); return 2; }
  s=strtoull(argv[1],0,10);
  if(!strcmp(argv[2],"testrng")) uECC_set_rng(rng);
  if(!strcmp(argv[2],"norng"))   uECC_set_rng(NULL);
  if(strcmp(argv[3],"none")){ if(unhex(argv[3],beacon,sizeof beacon)!=AUTH_BEACON_LEN){ fprintf(stderr,"bad beacon\n"); return 2; } bp=beacon; }
  for(int round=0; round<2; round++){
    memset(m1,0xEE,sizeof m1);
    int n=device_auth_build_msg1(&st,bp,m1,sizeof m1);
    if(n<0){ int untouched=1; for(size_t i=0;i<sizeof m1;i++) if(m1[i]!=0xEE) untouched=0;
             printf("ERR1 %d untouched=%d\n",n,untouched); fflush(stdout); return 0; }
    hex(round? "MSG1B":"MSG1",m1,(size_t)n);
  }
  while(fgets(line,sizeof line,stdin)){ size_t L=strlen(line); while(L&&(line[L-1]=='\n'||line[L-1]=='\r'))line[--L]=0;
    int k=unhex(line,m2,sizeof m2); if(k<0){ printf("ERR2 bad-hex\n"); fflush(stdout); continue; }
    int r=device_auth_process_msg2(&st,m2,(size_t)k,key); int left=0; for(size_t i=0;i<sizeof st;i++) left|=((const uint8_t*)&st)[i];
    if(r==0&&left){ printf("ERR2 state-not-wiped\n"); fflush(stdout); }
    else if(r==0)hex("KEY",key,16); else {printf("ERR2 %d\n",r);fflush(stdout);} }
  return 0; }
