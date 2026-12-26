// Portable unsigned bit-vector runtime for emitted SSA. Guest addresses
// cannot become host pointers except through the two checked translations.
#ifndef HOSTED
#define HOSTED 0
#endif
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
#if HOSTED
static unsigned char *host_region(U,U);
#endif
static unsigned char *region(U a, U n) {
#if HOSTED
    unsigned char *p=host_region(a,n);
    if(p)return p;
#endif
    if (!HOSTED && !PROCESS && n<=sizeof words && a-DATA <= sizeof words-n) return (unsigned char*)words+(a-DATA);
    if (n<=sizeof stack_bytes && a-STACK <= sizeof stack_bytes-n) return stack_bytes+(a-STACK);
    fprintf(stderr,"unmapped guest address 0x%" PRIx64 "\n",a);
    exit(3);
}
static const unsigned char *readonly(U a, U n);
static U aligned(U a,U n){
    if(a%n) { fputs("unaligned vector address\n",stderr);exit(7); }
    return a;
}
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
// Preserve overlapping string-copy behavior, including backwards walks.
static U copies_left;
static U copy_elements(U dst,U src,U count,U stride,U bytes,int fill){
    if(count>copies_left) { fputs("copy budget exhausted\n",stderr);exit(5); }
    copies_left-=count;
    for(U i=0;i<count;++i){
        store(dst,fill?src:load(src,bytes),bytes);
        if(!fill)src+=stride;
        dst+=stride;
    }
    return 0;
}
// Preserve raw lane bits, including signed zero. Guard conversions before
// casting so out-of-range or unordered input produces integer indefinite.
static float as_f32(U v){float x;memcpy(&x,&v,4);return x;}
static double as_f64(U v){double x;memcpy(&x,&v,8);return x;}
static U bits32(float x){uint32_t v;memcpy(&v,&x,4);return v;}
static U bits64(double x){U v;memcpy(&v,&x,8);return v;}
static U trunc32(double x){return x>=-0x1p31 && x<0x1p31 ? (uint32_t)(int32_t)x : 0x80000000ULL;}
static U trunc64(double x){return x>=-0x1p63 && x<0x1p63 ? (U)(int64_t)x : 0x8000000000000000ULL;}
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
typedef unsigned __int128 Wide;
static U mul_high(U a,U b,unsigned w,int is_signed) {
    U mask=UINT64_MAX>>(64-w);
    Wide product=is_signed
        ? (Wide)((__int128)(int64_t)sext(a,w)*(int64_t)sext(b,w))
        : (Wide)a*b;
    return (U)(product>>w)&mask;
}
// Unsigned magnitudes also cover INT128_MIN / -1 without host UB.
// A guest division fault remains observable even with dead destinations.
static U divide(U hi,U lo,U rhs,unsigned w,int is_signed,int remainder) {
    U sign=UINT64_C(1)<<(w-1);
    U mask=UINT64_MAX>>(64-w);
    Wide dividend=((Wide)hi<<w)|lo;
    int neg=is_signed && (hi&sign);
    int divisor_neg=is_signed && (rhs&sign);
    if(neg) dividend=(-dividend)&(((Wide)mask<<w)|mask);
    if(divisor_neg) rhs=(-rhs)&mask;
    if(!rhs) { fputs("division by zero\n",stderr);exit(6); }
    Wide q=dividend/rhs;
    U limit=is_signed ? sign-(neg==divisor_neg) : mask;
    if(q>limit) { fputs("quotient overflow\n",stderr);exit(6); }
    U value=remainder ? dividend%rhs : q;
    return (remainder ? neg : neg!=divisor_neg) ? (-value)&mask : value;
}
static U recovered(const U args[6]);

#if HOSTED
// main supplied by the SysV adapter
#elif PROCESS
int main(void) {
    const U args[6]={0};
    copies_left=50000;
    return (int)recovered(args);
}
#else
static void run(U args[6],int show_words) {
    copies_left=50000;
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
#include <time.h>
static U now_ns(void){
    struct timespec t;
    if(clock_gettime(CLOCK_MONOTONIC,&t))abort();
    return (U)t.tv_sec*1000000000+t.tv_nsec;
}
// Time only the recovered computation. Reset memory outside each interval.
static void bench(U args[6]){
    uint32_t initial[64];
    memcpy(initial,words,sizeof words);
    volatile U checksum=0;
    for(int round=0;round<8;round++){
        U total=0;
        for(int i=0;i<512;i++){
            copies_left=50000;
            memset(stack_bytes,0,sizeof stack_bytes);
            store(STACK+65528,STOP,8);
            memcpy(words,initial,sizeof words);
            U start=now_ns();
            U result=recovered(args);
            checksum+=result+words[i&63];
            total+=now_ns()-start;
        }
        if(round)printf("%" PRIu64 "\n",total/512);
    }
}
int main(int argc,char **argv) {
    U args[6]={0};
    int measure=argc==2 && !strcmp(argv[1],"--bench");
    if(measure || (argc==2 && !strcmp(argv[1],"--batch"))){
        while(scanf("%" SCNu64,&args[0])==1) {
            for(int i=1;i<6;i++) if(scanf("%" SCNu64,&args[i])!=1) return 2;
            for(int i=0;i<64;i++) if(scanf("%u",&words[i])!=1) return 2;
            if(measure){ bench(args); return 0; }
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
#endif

// GCC atomics operate on a checked host mapping. Do not split unaligned
// words into separate operations. The kind tags match ssa::Atomic.
#define WORD_CASE(T) { \
    T *p=(T*)ptr; T prior=(T)expected; \
    switch(kind){ \
    case 0: return __atomic_exchange_n(p,(T)value,__ATOMIC_SEQ_CST); \
    case 1: __atomic_compare_exchange_n(p,&prior,(T)value,0,__ATOMIC_SEQ_CST,__ATOMIC_SEQ_CST);return prior; \
    case 2: return __atomic_fetch_add(p,(T)value,__ATOMIC_SEQ_CST); \
    case 3: return __atomic_fetch_sub(p,(T)value,__ATOMIC_SEQ_CST); \
    case 4: return __atomic_fetch_and(p,(T)value,__ATOMIC_SEQ_CST); \
    case 5: return __atomic_fetch_or(p,(T)value,__ATOMIC_SEQ_CST); \
    case 6: return __atomic_fetch_xor(p,(T)value,__ATOMIC_SEQ_CST); \
    default: abort();} \
}
static U atomic_word(U a,U value,U expected,U n,unsigned kind){
    unsigned char *ptr=region(aligned(a,n),n);
    if((uintptr_t)ptr%n)abort();
    switch(n){
        case 1: WORD_CASE(uint8_t)
        case 2: WORD_CASE(uint16_t)
        case 4: WORD_CASE(uint32_t)
        case 8: WORD_CASE(uint64_t)
        default: abort();
    }
}
#undef WORD_CASE
