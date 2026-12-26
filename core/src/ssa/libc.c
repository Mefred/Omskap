// Linux x86-64 / glibc adapters. Pointers are translated individually.
// No guest function pointer or variadic list is passed to native libc.
#include <getopt.h>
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

static void guest_callback(U,U);
static struct {U fn,arg;} handlers[64];
static unsigned handler_count;
static void run_handlers(void){
    while(handler_count){
        unsigned i=--handler_count;
        guest_callback(handlers[i].fn,handlers[i].arg);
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

static U extended_service(U *s,unsigned service){
    U a=s[8],b=s[7],c=s[3],d=s[2],e=s[9],f=s[10];
    const char *text;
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
    case 62:{
        struct stat st={0};
        int rc=fstat((int)a,&st);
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
    default:abort();
    }
    return text?append(text):0;
}
