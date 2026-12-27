// Linux x86-64 / glibc adapters. Pointers are translated individually.
// No guest function pointer or variadic list is passed to native libc.
#include <getopt.h>
#include <signal.h>
#include <time.h>
#include <sys/inotify.h>
#include <sys/vfs.h>
#include <poll.h>
#include <langinfo.h>
#include <libintl.h>
#include <locale.h>
#include <stdio_ext.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <uchar.h>
#include <wchar.h>
#include <wctype.h>

static U guest_callback(U,U,U,U);
static struct {U fn,arg;} handlers[64];
static unsigned handler_count;
static void run_handlers(void){
    while(handler_count){
        unsigned i=--handler_count;
        guest_callback(handlers[i].fn,handlers[i].arg,0,STACK+65528);
    }
}

// getopt retains pointers into the option being parsed. The strings live
// in guest storage, while argv permutation is copied back after each call.
static U options(U *s,int extended){
    int count=(int)s[8],index=-1;
    U vector=s[7],table=extended?s[2]:0;
    if(count<1 || count>4096)abort();
    char *argv[4097];
    U original[4096];
    for(int i=0;i<count;i++){
        original[i]=load(vector+8*i,8);
        argv[i]=(char*)string_at(original[i]);
    }
    argv[count]=NULL;
    struct option opts[257]={0};
    int flags[256]={0};
    U dest[256]={0};
    if(table)for(int i=0;;i++){
        U at=table+i*32,name=load(at,8);
        if(!name)break;
        if(i==256)abort();
        opts[i].name=string_at(name);
        opts[i].has_arg=(int)load(at+8,4);
        dest[i]=load(at+16,8);
        if(dest[i])opts[i].flag=flags+i;
        opts[i].val=(int)load(at+24,4);
    }
    if(slot_optind)optind=(int)load(slot_optind,4);
    if(slot_opterr)opterr=(int)load(slot_opterr,4);
    if(optind<0||optind>count)abort();
    const char *shorts=string_at(s[3]);
    int result=extended?getopt_long(count,argv,shorts,table?opts:NULL,&index)
                       :getopt(count,argv,shorts);
    if(index>=0){
        if(s[9])store(s[9],index,4);
        if(dest[index])store(dest[index],flags[index],4);
    }
    if(slot_optind)store(slot_optind,optind,4);
    if(slot_optopt)store(slot_optopt,optopt,4);
    U arg=0;
    for(int i=0;i<count;i++){
        int j=i;
        if(argv[i]!=string_at(original[j])){
            for(j=0;j<count && argv[i]!=string_at(original[j]);j++);
            if(j==count)abort();
            store(vector+i*8,original[j],8);
        }
        if(optarg && (uintptr_t)optarg-(uintptr_t)argv[i]<=strlen(argv[i]))
            arg=original[j]+((uintptr_t)optarg-(uintptr_t)argv[i]);
    }
    if(slot_optarg)store(slot_optarg,arg,8);
    return (uint32_t)result;
}

// Sort guest addresses rather than exposing libc's temporary copies to
// guest code. Only the final permutation mutates the source array.
struct compare_frame { U target,sp; };
static int compare_guest(const void *left,const void *right,void *ctx){
    struct compare_frame *frame=ctx;
    return (int)guest_callback(frame->target,*(const U*)left,*(const U*)right,frame->sp);
}
static void sort_guest(U base,U count,U width,U target,U sp){
    if(count<2)return;
    if(!width || count>1048576 || sp<STACK+16)abort();
    U size=extent(count,width);
    unsigned char *src=range(base,size,1);
    unsigned char *copy=malloc(size);
    U *order=malloc(count*sizeof(U));
    if(!copy || !order)abort();
    for(U i=0;i<count;i++)order[i]=base+i*width;
    struct compare_frame frame={target,sp-16};
    qsort_r(order,count,sizeof(U),compare_guest,&frame);
    for(U i=0;i<count;i++)memcpy(copy+i*width,src+(order[i]-base),width);
    memcpy(src,copy,size);
    free(order);
    free(copy);
}
#if __GLIBC_PREREQ(2,38)
extern unsigned long long __isoc23_strtoull(const char*,char**,int);
extern long long __isoc23_strtoll(const char*,char**,int);
#endif
// Only these tokens may name native locale objects.
#define LOCALE_BASE 0x51000000ULL
static locale_t locales[32];
static locale_t locale_at(U token){
    U i=token-LOCALE_BASE;
    if(i>=32 || !locales[i])abort();
    return locales[i];
}
ADAPTER U extended_service(U *s,unsigned service){
    if(service>=137)return posix_service(s,service);
    U a=s[8],b=s[7],c=s[3],d=s[2],e=s[9],f=s[10];
    const char *text;
    U result;
    switch(service){
    case 50: text=setlocale((int)a,b?string_at(b):NULL);break;
    case 51: text=bindtextdomain(string_at(a),b?string_at(b):NULL);break;
    case 52: text=textdomain(a?string_at(a):NULL);break;
    case 53:{
        const char *msg=string_at(b);
        text=dcgettext(a?string_at(a):NULL,msg,(int)c);
        if(text==msg)return b;
        break;
    }
    case 54: text=nl_langinfo((nl_item)a);break;
    case 55: return MB_CUR_MAX;
    case 56:{
        char32_t ch=0;
        mbstate_t state={0};
        if(d)memcpy(&state,range(d,sizeof state,1),sizeof state);
        size_t n=mbrtoc32(&ch,b?(char*)range(b,c,0):NULL,c,d?&state:NULL);
        if(a && n!=(size_t)-1 && n!=(size_t)-2)store(a,ch,4);
        if(d)memcpy(range(d,sizeof state,1),&state,sizeof state);
        return n;
    }
    case 57:{
        mbstate_t state={0};
        if(a)memcpy(&state,range(a,sizeof state,0),sizeof state);
        return mbsinit(&state);
    }
    case 58: return iswprint((wint_t)a);
    case 59:
        if(handler_count==64)return (uint32_t)-1;
        handlers[handler_count].fn=a;
        handlers[handler_count++].arg=b;
        return 0;
    case 60: _exit((int)a);
    case 61: case 80: return options(s,service==61);
    case 114:case 115:case 62:{
        struct stat st={0};
        int rc=service==62?fstat((int)a,&st):service==114?lstat(string_at(a),&st):stat(string_at(a),&st);
        if(!rc)memcpy(range(b,sizeof st,1),&st,sizeof st);
        return (uint32_t)rc;
    }
    case 63:
        switch((int)b){
            case F_GETFD: case F_GETFL: return (uint32_t)fcntl((int)a,(int)b);
            case F_DUPFD: case F_DUPFD_CLOEXEC: case F_SETFD: case F_SETFL:
                return (uint32_t)fcntl((int)a,(int)b,(int)c);
            default:abort();
        }
    case 64:return posix_fadvise((int)a,b,c,(int)d);
    case 65:{
        if(b!=FIONREAD)abort();
        int value,rc=ioctl((int)a,FIONREAD,&value);
        if(!rc)store(c,value,4);
        return (uint32_t)rc;
    }
    case 66:return getpagesize();
    case 67:
        if(!a || (a&(a-1)) || a>SLOT){errno=EINVAL;return 0;}
        return resize_block(0,1,b,0);
    case 68:return lseek((int)a,b,(int)c);
    case 69:{
        off64_t src=b?load(b,8):0,dst=d?load(d,8):0;
        ssize_t n=copy_file_range((int)a,b?&src:NULL,(int)c,d?&dst:NULL,e,(unsigned)f);
        if(n>=0){if(b)store(b,src,8);if(d)store(d,dst,8);}
        return n;
    }
    case 70:{
        struct utsname info={0};
        int rc=uname(&info);
        if(!rc)memcpy(range(a,sizeof info,1),&info,sizeof info);
        return (uint32_t)rc;
    }
    case 71:return __fpending(stream(a));
    case 72:return __freading(stream(a));
    case 73:__fpurge(stream(a));return 0;
    case 74:clearerr(stream(a));return 0;
    case 75:return (uint32_t)fseeko(stream(a),b,(int)c);
    case 76:return (uint32_t)fputc((int)b,stream(a));
    case 77:{
        const char *src=string_at(b);
        U n=strlen(src);
        memcpy(range(a,n+1,1),src,n+1);
        return a+n;
    }
    case 78:{
        char *buf=(char*)range(b,c,1);
        text=strerror_r((int)a,buf,c);
        if(text==buf)return b;
        break;
    }
    case 79:return (uint32_t)format_list(stream(a),c,d);
    case 81:abort();
    case 82:return (uint32_t)fgetc(stream(a));
    case 83:return (uint32_t)ungetc((int)a,stream(b));
    case 84:{
        const char *mode=string_at(b);
        for(U i=3;i<64;i++)if(!streams[i]){
            streams[i]=fdopen((int)a,mode);
            return streams[i]?STREAM_BASE+i*STREAM_STEP:0;
        }
        errno=EMFILE;
        return 0;
    }
    case 85:
        if(c>d)abort();
        if(c)memcpy(range(a,c,1),range(b,c,0),c);
        return a;
    case 86:return strspn(string_at(a),string_at(b));
    case 87:return (uint32_t)strcoll(string_at(a),string_at(b));
    case 88:case 89:{
        if(!c)return 0;
        unsigned char *buf=range(a,c,0);
        unsigned char *match=service==88?memchr(buf,(int)b,c):memrchr(buf,(int)b,c);
        return match?a+(match-buf):0;
    }
    case 90:
        // An unbounded host rawmemchr could escape the guest allocation.
        for(U i=0;i<16777216;i++)if(load(a+i,1)==(unsigned char)b)return a+i;
        abort();
    case 91:case 92:{
        const char *str=string_at(a);
        char *end=NULL;
#if __GLIBC_PREREQ(2,38)
        result=service==91?__isoc23_strtoull(str,&end,(int)c):(U)__isoc23_strtoll(str,&end,(int)c);
#else
        abort();
#endif
        if(b && end)store(b,a+(end-str),8);
        return result;
    }
    case 93:
        sort_guest(a,b,c,d,s[5]);
        return 0;
    case 94:return (uint32_t)link(string_at(a),string_at(b));
    case 95:return (uint32_t)unlink(string_at(a));
    case 96:return (uint32_t)dup2((int)a,(int)b);
    case 97:return iswblank((wint_t)a);
    case 98:{
        FILE *file=freopen(a?string_at(a):NULL,string_at(b),stream(c));
        streams[(c-STREAM_BASE)/STREAM_STEP]=file;
        return file?c:0;
    }
    case 99:return TLS+176;
    case 127:return compile_pattern(a,b,c);
    case 128:return search_pattern(a,b,(int)c,(int)d,(int)e,f);
    case 129:{
        regex_t *r=pattern_at(a);
        regfree(r);
        *r=(regex_t){0};
        store(a,0,8);
        return 0;
    }
    case 130:
        if(c>d)abort();
        if(c)memmove(range(a,c,1),range(b,c,0),c);
        return a;
    case 131:
        if(c)memcpy(range(a,c,1),range(b,c,0),c);
        return a+c;
    case 132:{
        if(a)return getcwd((char*)range(a,b,1),b)?a:0;
        if(b>16777216)abort();
        char *path=getcwd(NULL,b);
        if(!path)return 0;
        U n=strlen(path)+1;
        U dst=resize_block(0,b?b:n,1,0);
        if(dst)memcpy(range(dst,n,1),path,n);
        free(path);
        return dst;
    }
    case 133:return (uint32_t)faccessat((int)a,string_at(b),(int)c,(int)d);
    case 134:{
        U n=0;
        while(n<b && load(a+n,1))n++;
        return n;
    }
    case 135:return (uint32_t)wcwidth((wchar_t)a);
    case 136:return iswcntrl((wint_t)a);
    case 108:return (uint32_t)raise((int)a);
    case 109:return (uint32_t)isatty((int)a);
    case 110:case 111:{
        const char *src=string_at(a);
        char *end;
        double x=service==110?strtod(src,&end):strtod_l(src,&end,locale_at(c));
        if(b)store(b,a+(end-src),8);
        memcpy(&s[24],&x,sizeof x);
        return 0;
    }
    case 112:{
        if(c)abort();
        for(U i=0;i<32;i++)if(!locales[i]){
            locales[i]=newlocale((int)a,string_at(b),NULL);
            return locales[i]?LOCALE_BASE+i:0;
        }
        errno=ENOMEM;return 0;
    }
    case 113:{
        struct timespec req,rem;
        memcpy(&req,range(a,sizeof req,0),sizeof req);
        int rc=nanosleep(&req,&rem);
        if(rc && errno==EINTR && b)memcpy(range(b,sizeof rem,1),&rem,sizeof rem);
        return (uint32_t)rc;
    }
    case 116:
        if((int)b!=0)abort();
        return (uint32_t)kill((pid_t)a,0);
    case 117:return (uint32_t)inotify_init();
    case 118:return (uint32_t)pause();
    case 119:return (uint32_t)inotify_add_watch((int)a,string_at(b),(uint32_t)c);
    case 120:{
        struct statfs info={0};
        int rc=fstatfs((int)a,&info);
        if(!rc)memcpy(range(b,sizeof info,1),&info,sizeof info);
        return (uint32_t)rc;
    }
    case 121:return (uint32_t)inotify_rm_watch((int)a,(int)b);
    case 122:return (uint32_t)ftruncate((int)a,(off_t)b);
    case 123:case 124:{
        char *path=(char*)range(a,strlen(string_at(a))+1,1);
        return (uint32_t)(service==124?mkstemp(path):mkostemp(path,(int)b));
    }
    case 126:freelocale(locale_at(a));locales[a-LOCALE_BASE]=NULL;return 0;
    case 100:{
        if(b>1)abort();
        void (*old)(int)=signal((int)a,b?SIG_IGN:SIG_DFL);
        if(old==SIG_ERR)return (U)-1;
        if(old!=SIG_DFL && old!=SIG_IGN)abort();
        return old==SIG_IGN;
    }
    case 101:
        if(b || d>16777216)abort();
        return (uint32_t)setvbuf(stream(a),NULL,(int)c,d);
    case 102:{
        struct pollfd descriptors[256];
        if(b>256)abort();
        for(U i=0;i<b;i++){
            descriptors[i].fd=(int)load(a+8*i,4);
            descriptors[i].events=(short)load(a+8*i+4,2);
            descriptors[i].revents=0;
        }
        int n=poll(descriptors,b,(int)c);
        if(n>=0)for(U i=0;i<b;i++)store(a+8*i+6,descriptors[i].revents,2);
        return (uint32_t)n;
    }
    case 103:return TLS+192;
    case 104:case 105:case 106:case 107:{
        // Never hand a guest format or a pointer into guest storage to libc.
        U capacity=service==107?(U)-1:service==104?c:b;
        if(service==105 && capacity>d)abort();
        char *buf=NULL;
        size_t len=0;
        FILE *out=open_memstream(&buf,&len);
        if(!out)return (uint32_t)-1;
        int n=formatted(s,out,service==107?1:service==104?3:service==105?4:2);
        if(fclose(out) || n<0){free(buf);return (uint32_t)-1;}
        if(service==104 && len>=capacity)abort();
        if(capacity){
            U used=len<capacity?len:capacity-1;
            memcpy(range(a,used+1,1),buf,used);
            store(a+used,0,1);
        }
        free(buf);
        return (uint32_t)n;
    }

    default:abort();
    }
    return text?append(text):0;
}
