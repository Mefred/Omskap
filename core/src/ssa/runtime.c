// Portable unsigned bit-vector runtime for emitted SSA. Guest addresses
// cannot become host pointers except through the two checked translations.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <inttypes.h>
typedef uint64_t U;
#define DATA 0x10000000ULL
#define STACK 0x70000000ULL
#define STOP 0x60000000ULL
static unsigned char stack_bytes[65536];
static uint32_t words[64];
static unsigned char *region(U a, U n) {
    if (a-DATA <= sizeof words-n) return (unsigned char*)words+(a-DATA);
    if (a-STACK <= sizeof stack_bytes-n) return stack_bytes+(a-STACK);
    fprintf(stderr,"unmapped guest address 0x%" PRIx64 "\n",a);
    exit(3);
}
static const unsigned char *readonly(U a, U n);
static U load(U a, U n) {
    U x=0;
    const unsigned char *data=readonly(a,n);
    memcpy(&x,data?data:region(a,n),n);
    return x;
}
static U store(U a,U x,U n) {
    memcpy(region(a,n),&x,n);
    return 0;
}
static U sext(U x,unsigned w) {
    U sign=UINT64_C(1)<<(w-1);
    return (x^sign)-sign;
}
static U mul_overflow(U a,U b,unsigned w) {
    U mask=UINT64_MAX>>(64-w);
    __int128 product=(__int128)(int64_t)sext(a&mask,w)*(int64_t)sext(b&mask,w);
    __int128 bound=(__int128)1<<(w-1);
    return product < -bound || product >= bound;
}
static U recovered(const U args[6]);

static void run(U args[6],int show_words) {
    memset(stack_bytes,0,sizeof stack_bytes);
    store(STACK+65528,STOP,8);
    U result=recovered(args);
    printf("%" PRIu64,result);
    for(int j=0;j<show_words;++j) printf(" %u",words[j]);
    putchar('\n');
}
static U parse(const char *s) {
    char *end;
    errno=0;
    U value=strtoull(s,&end,s[0]=='0' && s[1]=='x'?16:10);
    if(errno || !*s || *end || *s=='-') exit(2);
    return value;
}
int main(int argc,char **argv) {
    U args[6]={0};
    if(argc==2 && !strcmp(argv[1],"--batch")){
        while(scanf("%" SCNu64,&args[0])==1) {
            for(int i=1;i<6;i++) if(scanf("%" SCNu64,&args[i])!=1) return 2;
            for(int i=0;i<64;i++) if(scanf("%u",&words[i])!=1) return 2;
            run(args,64);
        }
        return 0;
    }
    int n=0, data=0, size=0;
    for(int i=1;i<argc;i++) {
        if(!data && !strcmp(argv[i],":")){ data=1;continue; }
        if(data){
            U v=parse(argv[i]);
            if(size==64 || v>UINT32_MAX) return 2;
            words[size++]=v;
        }else{
            if(n==6)return 2;
            args[n++]=!strcmp(argv[i],"@")?DATA:parse(argv[i]);
        }
    }
    run(args,size);
    return 0;
}
