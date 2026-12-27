// x86-64 Linux and glibc layouts. Directory tokens and their entry
// buffers are separate so translated code cannot access a native DIR.
#include <dirent.h>
#include <fnmatch.h>
#include <locale.h>
#include <sys/resource.h>
#include <sys/xattr.h>
#include <sys/stat.h>
#include <signal.h>
#include <time.h>
#include <sys/sysinfo.h>
#include <sched.h>
#include <libintl.h>
static U guest_callback(U,U,U,U);
// Native signal context can interrupt the guest allocator or any libc call.
// Run translated callbacks only after the adapter has saved guest errno.
static volatile sig_atomic_t pending[NSIG],signal_ready;
static U signal_pc[NSIG];
static void defer_signal(int sig){
    if(sig==SIGSEGV || sig==SIGBUS || sig==SIGILL || sig==SIGFPE || sig==SIGABRT)_Exit(125);
    pending[sig]=1;
    signal_ready=1;
}
static void deliver_signals(U sp){
    static int busy;
    if(!signal_ready || busy)return;
    busy=1;
    signal_ready=0;
    for(int sig=1;sig<NSIG;sig++){
        if(!pending[sig])continue;
        pending[sig]=0;
        struct sigaction action;
        if(sigaction(sig,NULL,&action) || action.sa_handler!=defer_signal)abort();
        sigset_t old;
        sigaddset(&action.sa_mask,sig);
        if(sigprocmask(SIG_BLOCK,&action.sa_mask,&old))abort();
        guest_callback(signal_pc[sig],sig,0,(sp&~15ULL)-152);
        if(sigprocmask(SIG_SETMASK,&old,NULL))abort();
    }
    busy=0;
}

#define DIR_BASE 0x53000000ULL
#define DIRENT_BASE 0x54000000ULL
static DIR *dirs[64];
static struct dirent entries[64];
static DIR *directory(U token){
    U index=token-DIR_BASE;
    if(index>=64 || !dirs[index])abort();
    return dirs[index];
}
static const unsigned char *dirent_fields(U addr,U n){
    U delta=addr-DIRENT_BASE,index=delta/sizeof(struct dirent),pos=delta%sizeof(struct dirent);
    if(index>=64 || !dirs[index] || n>sizeof(struct dirent)-pos)return NULL;
    return (const unsigned char*)&entries[index]+pos;
}
static void get_mask(U p,sigset_t *mask){
    sigemptyset(mask);
    // Linux uses the first 64 bits of the glibc sigset_t.
    memcpy(mask,range(p,8,0),8);
}
static void put_mask(U p,const sigset_t *mask){
    memcpy(range(p,sizeof *mask,1),mask,sizeof *mask);
}
// Keep opaque pthread objects out of the guest address space. Only default
// attributes and a single thread are supported. Contention is a hard error.
#include <pthread.h>
static struct synchronization {
    U address;
    int condition;
    union {pthread_mutex_t lock;pthread_cond_t cv;};
} objects[1024];
static int synchronize(unsigned service,U addr,U attr){
    int condition=service>=177,init=service==173 || service==177;
    U size=condition?sizeof(pthread_cond_t):sizeof(pthread_mutex_t);
    range(addr,size,1);
    struct synchronization *obj=NULL;
    for(unsigned i=0;i<1024;i++){
        if(objects[i].address==addr){
            if(init || objects[i].condition!=condition)abort();
            obj=objects+i;
            break;
        }
        if(init && !objects[i].address)obj=objects+i;
    }
    if(!addr || !obj)abort();
    if(init){
        if(attr)abort();
        int rc=condition?pthread_cond_init(&obj->cv,NULL):pthread_mutex_init(&obj->lock,NULL);
        if(!rc){obj->address=addr;obj->condition=condition;}
        return rc;
    }
    if(service==179)return pthread_cond_signal(&obj->cv);
    if(service==175){
        int rc=pthread_mutex_trylock(&obj->lock);
        if(rc==EBUSY)abort();
        return rc;
    }
    if(service==176)return pthread_mutex_unlock(&obj->lock);
    int rc=condition?pthread_cond_destroy(&obj->cv):pthread_mutex_destroy(&obj->lock);
    if(!rc)obj->address=0;
    return rc;
}
// glibc x86-64 stores nine ints, padding, gmtoff, then a zone pointer.
// Copy only the fields and translate the pointer in both directions.
_Static_assert(sizeof(struct tm)==56 && __builtin_offsetof(struct tm,tm_zone)==48,"unsupported tm layout");
static void put_calendar(U ptr,const struct tm *value){
    memcpy(range(ptr,36,1),value,36);
    store(ptr+40,value->tm_gmtoff,8);
    store(ptr+48,value->tm_zone?append(value->tm_zone):0,8);
}
static U calendar(unsigned service,U a,U b,U c,U d){
    struct tm value={0};
    if(service==180 || service==181){
        time_t t=(time_t)load(a,8);
        if(!(service==180?localtime_r(&t,&value):gmtime_r(&t,&value)))return 0;
        put_calendar(b,&value);
        return b;
    }
    U ptr=service==182?d:a;
    memcpy(&value,range(ptr,36,0),36);
    if(service==182){
        value.tm_gmtoff=(long)load(ptr+40,8);
        U zone=load(ptr+48,8);
        value.tm_zone=zone?string_at(zone):NULL;
        return strftime((char*)range(a,b,1),b,string_at(c),&value);
    }
    time_t result=service==183?timegm(&value):mktime(&value);
    if(result!=-1 || errno!=EOVERFLOW)put_calendar(a,&value);
    return result;
}
ADAPTER U posix_service(U *s,unsigned service){
    U a=s[8],b=s[7],c=s[3],d=s[2],e=s[9];
    switch(service){
    case 137:
        for(U i=0;i<64;i++)if(!dirs[i]){
            dirs[i]=opendir(string_at(a));
            return dirs[i]?DIR_BASE+i:0;
        }
        errno=EMFILE;return 0;
    case 138:{
        struct dirent *item=readdir(directory(a));
        if(!item)return 0;
        if(item->d_reclen>sizeof *item)abort();
        U index=a-DIR_BASE;
        memset(entries+index,0,sizeof *item);
        memcpy(entries+index,item,item->d_reclen);
        return DIRENT_BASE+sizeof *item*index;
    }
    case 139:{
        int rc=closedir(directory(a));
        dirs[a-DIR_BASE]=NULL;
        return (uint32_t)rc;
    }
    case 140:return (uint32_t)dirfd(directory(a));
    case 141:return (uint32_t)fnmatch(string_at(a),string_at(b),(int)c);
    case 142:{
        struct statx st={0};
        int rc=statx((int)a,string_at(b),(int)c,(unsigned)d,&st);
        if(!rc)memcpy(range(e,sizeof st,1),&st,sizeof st);
        return (uint32_t)rc;
    }
    case 143:return (uint32_t)gethostname((char*)range(a,b,1),b);
    case 144:return (uint32_t)tcgetpgrp((int)a);
    case 145:case 146:case 147:{
        char *buf=c?(char*)range(b,c,1):NULL;
        if(service==147)return flistxattr((int)a,buf,c);
        return service==146?llistxattr(string_at(a),buf,c):listxattr(string_at(a),buf,c);
    }
    case 148:case 149:case 150:{
        void *buf=d?range(c,d,1):NULL;
        const char *name=string_at(b);
        if(service==150)return fgetxattr((int)a,name,buf,d);
        return service==149?lgetxattr(string_at(a),name,buf,d):getxattr(string_at(a),name,buf,d);
    }
    case 151:{
        struct timespec t={0};
        int rc=clock_gettime((int)a,&t);
        if(!rc)memcpy(range(b,sizeof t,1),&t,sizeof t);
        return (uint32_t)rc;
    }
    case 152:case 153:case 154:case 155:case 168:{
        sigset_t mask={0},old={0};
        if(service==155 || service==168){
            if(b)get_mask(b,&mask);
            int rc=(service==155?sigprocmask:pthread_sigmask)((int)a,b?&mask:NULL,c?&old:NULL);
            if(!rc && c)put_mask(c,&old);
            return (uint32_t)rc;
        }
        if(service!=152)get_mask(a,&mask);
        if(service==154)return (uint32_t)sigismember(&mask,(int)b);
        int rc=service==153?sigaddset(&mask,(int)b):sigemptyset(&mask);
        if(!rc)put_mask(a,&mask);
        return (uint32_t)rc;
    }
    case 156:{
        struct sigaction act={0},old={0};
        int sig=(int)a;
        U handler=b?load(b,8):0;
        if(b){
            act.sa_handler=handler>1?defer_signal:handler?SIG_IGN:SIG_DFL;
            get_mask(b+8,&act.sa_mask);
            act.sa_flags=(int)load(b+136,4);
            if(handler>1 && (sig>=SIGRTMIN || (act.sa_flags&(SA_NODEFER|SA_RESETHAND))))abort();
            if(act.sa_flags&~(SA_RESTART|SA_NODEFER|SA_RESETHAND|SA_NOCLDSTOP|SA_NOCLDWAIT))abort();
        }
        int rc=sigaction((int)a,b?&act:NULL,c?&old:NULL);
        if(!rc && c){
            if(old.sa_handler!=SIG_DFL && old.sa_handler!=SIG_IGN && old.sa_handler!=defer_signal)abort();
            store(c,old.sa_handler==defer_signal?signal_pc[sig]:(U)(old.sa_handler==SIG_IGN),8);
            put_mask(c+8,&old.sa_mask);
            store(c+136,old.sa_flags&~0x04000000,4); // strip native SA_RESTORER
            store(c+144,0,8);
        }
        if(!rc && b)signal_pc[sig]=handler;
        return (uint32_t)rc;
    }
    case 157:{
        struct lconv *lc=localeconv();
        const char *str[]={lc->decimal_point,lc->thousands_sep,lc->grouping,
            lc->int_curr_symbol,lc->currency_symbol,lc->mon_decimal_point,
            lc->mon_thousands_sep,lc->mon_grouping,lc->positive_sign,lc->negative_sign};
        U ptr=TLS+6144;
        for(int i=0;i<10;i++)store(ptr+8*i,append(str[i]),8);
        memcpy(range(ptr+80,14,1),&lc->int_frac_digits,14);
        return ptr;
    }
    case 158:return sysconf((int)a);
    case 159:{
        struct rlimit lim={0};
        int rc=getrlimit((int)a,&lim);
        if(!rc)memcpy(range(b,sizeof lim,1),&lim,sizeof lim);
        return (uint32_t)rc;
    }
    case 160:return getrandom(range(a,b,1),b,(unsigned)c);
    case 161:return strxfrm(c?(char*)range(a,c,1):NULL,string_at(b),c);
    case 162:{
        // First return of _setjmp. Store only guest callee-saves, post-return
        // stack and continuation. Nonlocal restore is not supported.
        const unsigned slots[]={4,6,13,14,15,16};
        for(int i=0;i<6;i++)store(a+8*i,s[slots[i]],8);
        store(a+48,s[5]+8,8);
        store(a+56,load(s[5],8),8);
        store(a+64,0,4);
        return 0;
    }
    case 163:{
        struct sysinfo info={0};
        int rc=sysinfo(&info);
        if(!rc)memcpy(range(a,sizeof info,1),&info,sizeof info);
        return (uint32_t)rc;
    }
    case 164:
        if(a>134217728){errno=ENOMEM;return 0;}
        return resize_block(0,(a+63)/64,8,1);
    case 165:if(a)resize_block(a,0,0,0);return 0;
    case 166:{
        if(b>16777216)abort();
        cpu_set_t *set=calloc(1,b);
        if(!set)abort();
        int rc=sched_getaffinity((int)a,b,set);
        if(!rc)memcpy(range(c,b,1),set,b);
        free(set);
        return (uint32_t)rc;
    }
    case 167:{
        const unsigned char *set=range(b,a,0);
        unsigned count=0;
        for(U i=0;i<a;i++)count+=__builtin_popcount(set[i]);
        return count;
    }
    case 169:{
        const char *src=string_at(b);
        U len=strlen(src);
        if(len>=c)abort();
        memcpy(range(a,len+1,1),src,len+1);
        return a+len;
    }
    case 170:if(b>c)abort();explicit_bzero(range(a,b,1),b);return 0;
    case 171:{
        const char *one=string_at(b),*many=string_at(c);
        const char *translated=dcngettext(a?string_at(a):NULL,one,many,d,(int)e);
        return translated==one?b:translated==many?c:append(translated);
    }
    case 172:return (uint32_t)euidaccess(string_at(a),(int)b);
    case 173 ... 179:return synchronize(service,a,b);
    case 180 ... 184:return calendar(service,a,b,c,d);
    default:abort();
    }
}
