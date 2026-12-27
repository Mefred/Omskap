// GNU regex uses host-owned compiled state. Guest pattern buffers retain
// a token and public counts. Never copy the native regex_t into the image.
#include <regex.h>
#define PATTERN_BASE 0x52000000ULL
static regex_t patterns[64];
static U slot_syntax;
static regex_t *pattern_at(U p){
    U index=load(p,8)-PATTERN_BASE;
    if(index>=64 || !patterns[index].buffer)abort();
    return patterns+index;
}
static U compile_pattern(U text,U n,U dest){
    if(n>1048576 || load(dest,8) || load(dest+8,8) || load(dest+40,8))abort();
    const char *src=(const char*)range(text,n,0);
    for(U i=0;i<64;i++)if(!patterns[i].buffer){
        regex_t *r=patterns+i;
        reg_syntax_t saved=re_syntax_options;
        if(slot_syntax)re_set_syntax(load(slot_syntax,8));
        const char *error=re_compile_pattern(src,n,r);
        re_set_syntax(saved);
        if(error){
            regfree(r);
            *r=(regex_t){0};
            return append(error);
        }
        store(dest,PATTERN_BASE+i,8);
        store(dest+8,r->allocated,8);
        store(dest+16,r->used,8);
        store(dest+24,r->syntax,8);
        store(dest+48,r->re_nsub,8);
        return 0;
    }
    abort();
}
// glibc x86-64 re_registers contains two pointers to signed 32-bit
// offsets. Copy results into guest allocations only after a match.
static U search_pattern(U p,U text,int len,int start,int distance,U regs){
    regex_t *r=pattern_at(p);
    if(len<0 || r->re_nsub>1022)abort();
    const char *src=(const char*)range(text,(U)len,0);
    regoff_t first[1024],last[1024];
    unsigned count=r->re_nsub+2;
    for(unsigned i=0;i<count;i++)first[i]=last[i]=-1;
    struct re_registers offsets={count,first,last};
    r->regs_allocated=REGS_FIXED;
    int pos=re_search(r,src,len,start,distance,regs?&offsets:NULL);
    if(pos>=0 && regs){
        unsigned cap=load(regs,4);
        if(!cap){
            U a=resize_block(0,count,sizeof(regoff_t),0);
            U b=resize_block(0,count,sizeof(regoff_t),0);
            if(!a || !b)abort();
            store(regs+8,a,8);
            store(regs+16,b,8);
            store(regs,count,4);
        }else if(cap<count)abort();
        memcpy(range(load(regs+8,8),count*sizeof(regoff_t),1),first,count*sizeof(regoff_t));
        memcpy(range(load(regs+16,8),count*sizeof(regoff_t),1),last,count*sizeof(regoff_t));
    }
    return (uint32_t)pos;
}
