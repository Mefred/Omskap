// Minimal hosted SysV environment. Translate all pointers before libc sees
// them. There are no calls through guest addresses or guest format strings.
#include <unistd.h>
#include <fcntl.h>
#include <sys/random.h>
#include <sys/auxv.h>
#define ARGS 0x30000000ULL
#define TLS 0x40000000ULL
static unsigned char args_area[1048576], tls_area[8192];
static U cursor, saved_env;
// A virtual slot per live allocation keeps host pointers private and
// makes checked translation constant-time. Leave a gap after each block.
#define HEAP_BASE (1ULL<<44)
#define SLOT (1ULL<<25)
#define SLOTS 65536
static struct allocation {unsigned char *ptr; U len;} heap[SLOTS];
static U live, next_slot;
static unsigned char *heap_region(U a,U n){
    U id=(a-HEAP_BASE)/SLOT, off=(a-HEAP_BASE)%SLOT;
    if(id>=SLOTS || !heap[id].ptr || n>heap[id].len || off>heap[id].len-n)return NULL;
    return heap[id].ptr+off;
}
static U resize_block(U old,U count,U width,int zero){
    U id;
    if(old){
        id=(old-HEAP_BASE)/SLOT;
        if(id>=SLOTS || old%SLOT || !heap[id].ptr)abort();
        if(!count || !width){
            live-=heap[id].len;
            free(heap[id].ptr);
            heap[id]=(struct allocation){0};
            return 0;
        }
    }else{
        id=next_slot;
        while(heap[id].ptr){
            id=(id+1)%SLOTS;
            if(id==next_slot){errno=ENOMEM;return 0;}
        }
        next_slot=(id+1)%SLOTS;
    }
    if(width && count>16777216/width){errno=ENOMEM;return 0;}
    U len=count*width;
    if(live-heap[id].len+len>67108864){errno=ENOMEM;return 0;}
    unsigned char *ptr=realloc(heap[id].ptr,len?len:1);
    if(!ptr)return 0;
    if(zero)memset(ptr,0,len);
    live=live-heap[id].len+len;
    heap[id]=(struct allocation){ptr,len};
    return HEAP_BASE+id*SLOT;
}
static unsigned char *range(U a,U n,int writable) {
    if(n>16777216)abort();
    if(!writable){
        const unsigned char *p=readonly(a,n);
        if(p)return (unsigned char*)p;
    }
    return region(a,n);
}
static const char *string_at(U a){
    U len=0;
    while(len<sizeof args_area && load(a+len,1))len++;
    if(len==sizeof args_area)abort();
    return (const char*)range(a,len+1,0);
}
static U append(const char *text){
    U n=strlen(text)+1, result=ARGS+cursor;
    if(n>sizeof args_area-cursor)abort();
    memcpy(args_area+cursor,text,n);
    cursor+=n;
    return result;
}
static void check_flags(U b){
    if((unsigned)b & ~(O_ACCMODE|O_CREAT|O_EXCL|O_TRUNC|O_APPEND|O_NONBLOCK|O_NOCTTY|O_CLOEXEC|O_NOFOLLOW))abort();
}
// No syscall numbers or guest addresses are forwarded to the kernel.
// The raw Linux ABI returns negative errno without setting libc's errno.
static void linux_io(U *s,U number,U resume){
    U a=s[8],b=s[7],c=s[3],d=s[11]; // rdi, rsi, rdx, r10
    int saved=errno;
    int64_t result;
    switch(number){
    case 0:result=read((int)a,c?range(b,c,1):NULL,c);break;
    case 1:result=write((int)a,c?range(b,c,0):NULL,c);break;
    case 2:check_flags(b);result=open(string_at(a),(int)b,(mode_t)c);break;
    case 3:result=close((int)a);break;
    case 8:result=lseek((int)a,(off_t)b,(int)c);break;
    case 17:result=pread((int)a,c?range(b,c,1):NULL,c,(off_t)d);break;
    case 18:result=pwrite((int)a,c?range(b,c,0):NULL,c,(off_t)d);break;
    case 60:case 231:_Exit((int)a);
    case 257:check_flags(c);result=openat((int)a,string_at(b),(int)c,(mode_t)d);break;
    default:abort();
    }
    s[1]=result==-1?(U)-(int64_t)errno:(U)result;
    errno=saved;
    s[2]=resume;
    // R11 receives the user flags. Model the tracked subset and Linux IF.
    s[12]=0x202 | s[17] | (s[21]<<2) | (s[18]<<6) | (s[19]<<7)
                | (s[56]<<10) | (s[20]<<11);
}
static void init_state(U *s,const U *a){
#if RAW_ENTRY
    // Entry stack: argc, argv and envp vectors including terminators,
    // AT_PAGESZ, then AT_NULL. The actual strings stay in argument storage.
    U count=a[0]+2;
    while(load(ARGS+8*(count-1),8))count++;
    if(count>4096)abort();
    s[5]=(STACK+65536-8*(count+5)) & ~15ULL;
    store(s[5],a[0],8);
    for(U i=0;i<count;i++)store(s[5]+8*(i+1),load(ARGS+8*i,8),8);
    store(s[5]+8*(count+1),6,8);
    store(s[5]+8*(count+2),4096,8);
    store(s[5]+8*(count+3),0,8);
    store(s[5]+8*(count+4),0,8);
#else
    s[8]=a[0];s[7]=a[1];s[3]=a[2];s[5]=STACK+65528;s[22]=TLS;
#endif
}
#include <ctype.h>
static U short_name,slot_optind,slot_opterr,slot_optarg,slot_optopt;
static void bind_streams(void);
// Each translated import wrapper has a constant service ID. Specialize
// both switches there so unrelated adapters and their static dependencies
// disappear. Keep ordinary functions for fast unoptimized builds.
#if defined(__OPTIMIZE__) && defined(__GNUC__)
#define ADAPTER static inline __attribute__((always_inline))
#else
#define ADAPTER static
#endif
ADAPTER U extended_service(U*,unsigned);
static void run_handlers(void);
static void deliver_signals(U);
ADAPTER U invoke(U *s,unsigned service){
    U a=s[8],b=s[7],c=s[3],result=0;
    errno=(int)load(TLS+128,4);
    switch(service){
    case 1: result=(U)read((int)a,range(b,c,1),c);break;
    case 2: result=(U)write((int)a,range(b,c,0),c);break;
    case 3:
        check_flags(b);
        result=(U)open(string_at(a),(int)b,(mode_t)c);break;
    case 4: result=(U)close((int)a);break;
    case 5: result=TLS+128;break;
    case 6: perror(a?string_at(a):NULL);break;
    case 7: result=strlen(string_at(a));break;
    case 8: result=(uint32_t)strcmp(string_at(a),string_at(b));break;
    case 125:
        if(getauxval(AT_SECURE))break;
        // fall through to the guest environment for the actual pointer
    case 9: {
        const char *name=string_at(a);
        U n=strlen(name);
        for(U at=saved_env;load(at,8);at+=8) {
            U slot=load(at,8);
            const char *pair=string_at(slot);
            if(!strncmp(name,pair,n)&&pair[n]=='='){result=slot+n+1;break;}
        }
        break;
    }
    case 10: result=(uint32_t)puts(string_at(a));break;
    case 11: result=(uint32_t)putchar((int)a);break;
    case 12: result=(uint32_t)getchar();break;
    case 13: abort();
    case 14: exit((int)a);
    case 15: memcpy(range(a,c,1),range(b,c,0),c);result=a;break;
    case 16: memmove(range(a,c,1),range(b,c,0),c);result=a;break;
    case 17: memset(range(a,c,1),(int)b,c);result=a;break;
    case 18: result=(uint32_t)memcmp(range(a,c,0),range(b,c,0),c);break;
    case 19:
        // Fixed-length fields need no trailing NUL. Stop at the first
        // mismatch before touching any bytes outside either field.
        for(U i=0;i<c;i++){
            int x=(int)load(a+i,1),y=(int)load(b+i,1);
            if(x!=y || !x){result=(uint32_t)(x-y);break;}
        }
        break;
    case 20: result=resize_block(0,1,a,0);break;
    case 21: result=resize_block(0,a,b,1);break;
    case 22: result=resize_block(a,1,b,0);break;
    case 23: if(a)resize_block(a,0,0,0);break;
    case 24: {
        const char *src=string_at(a);
        U len=strlen(src)+1;
        result=resize_block(0,1,len,0);
        if(result)memcpy(range(result,len,1),src,len);
        break;
    }
    case 25: result=resize_block(a,b,c,0);break;
    case 26: result=(uint32_t)formatted(s,stdout,0);break;
    case 27: result=(uint32_t)formatted(s,stdout,1);break;
    case 28: result=(uint32_t)formatted(s,stream(a),1);break;
    case 29: result=(uint32_t)formatted(s,stream(a),2);break;
    case 30: result=fwrite(range(a,extent(b,c),0),b,c,stream(s[2]));break;
    case 31: result=fread(range(a,extent(b,c),1),b,c,stream(s[2]));break;
    case 32: result=(uint32_t)fputs(string_at(a),stream(b));break;
    case 33: result=fgets((char*)range(a,(uint32_t)b,1),(int)b,stream(c))?a:0;break;
    case 34: result=feof(stream(a));break;
    case 35: result=ferror(stream(a));break;
    case 36: result=(uint32_t)fflush(a?stream(a):NULL);break;
    case 37: result=open_stream(a,b);break;
    case 38: result=(uint32_t)fclose(stream(a));streams[(a-STREAM_BASE)/STREAM_STEP]=NULL;break;
    case 39: result=(uint32_t)fileno(stream(a));break;
    case 40: result=(uint32_t)fputc((int)a,stream(b));break;
    case 41: result=(uint32_t)fgetc(stream(a));break;
    case 42: result=(uint32_t)access(string_at(a),(int)b);break;
    case 43: result=(U)readlink(string_at(a),(char*)range(b,c,1),c);break;
    case 44: case 45: {
        const char *str=string_at(a);
        const char *found=service==44?strchr(str,(int)b):strrchr(str,(int)b);
        if(found)result=a+(found-str);
        break;
    }
    case 46: {
        const char *str=string_at(b);
        U n=strlen(str)+1;
        memcpy(range(a,n,1),str,n);
        result=a;
        break;
    }
    case 47: case 48: {
        const char *str=string_at(a);
        char *end=NULL;
        result=service==47?(U)strtol(str,&end,(int)c):strtoul(str,&end,(int)c);
        if(b && end)store(b,a+(end-str),8);
        break;
    }
    case 49: result=TLS+160;break;
    default: result=extended_service(s,service);break;
    }
    store(TLS+128,(unsigned)errno,4);
    s[1]=result;
    deliver_signals(s[5]);
    U pc=load(s[5],8);
    s[5]+=8;
    return pc;
}
int main(int argc,char **argv,char **envp){
    U n=0;
    while(envp[n])n++;
    cursor=((U)argc+n+2)*8;
    if(cursor>=sizeof args_area)abort();
    saved_env=ARGS+8*((U)argc+1);
    for(int i=0;i<argc;i++)store(ARGS+8*(U)i,append(argv[i]),8);
    for(U i=0;i<n;i++)store(saved_env+8*i,append(envp[i]),8);
    if(getrandom(tls_area+40,8,0)!=8)abort();
    tls_area[40]=0;
    streams[0]=stdin;streams[1]=stdout;streams[2]=stderr;
    const char *slash=strrchr(argv[0],'/');
    short_name=load(ARGS,8)+(slash?slash+1-argv[0]:0);
    bind_streams();
    if(slot_optind)store(slot_optind,1,4);
    if(slot_opterr)store(slot_opterr,1,4);
    if(slot_optopt)store(slot_optopt,'?',4);
    if(atexit(run_handlers))abort();
    store(TLS+176,TLS+2048,8);
    store(TLS+192,TLS+4096,8);
    memcpy(tls_area+3584,*__ctype_tolower_loc()-128,384*sizeof(int));
    memcpy(tls_area+1536,*__ctype_toupper_loc()-128,384*sizeof(int));
    store(TLS+160,TLS+512,8);
    memcpy(tls_area+256,*__ctype_b_loc()-128,384*sizeof(unsigned short));
    store(STACK+65528,STOP,8);
    copies_left=50000000;
    U args[6]={(U)argc,ARGS,saved_env};
    return (int)recovered(args);
}
