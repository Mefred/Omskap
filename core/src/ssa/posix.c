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
    case 152:case 153:case 154:case 155:{
        sigset_t mask={0},old={0};
        if(service==155){
            if(b)get_mask(b,&mask);
            int rc=sigprocmask((int)a,b?&mask:NULL,c?&old:NULL);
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
        if(b){
            U handler=load(b,8);
            if(handler>1)abort();
            act.sa_handler=handler?SIG_IGN:SIG_DFL;
            get_mask(b+8,&act.sa_mask);
            act.sa_flags=(int)load(b+136,4);
            if(act.sa_flags&~(SA_RESTART|SA_NODEFER|SA_RESETHAND|SA_NOCLDSTOP|SA_NOCLDWAIT))abort();
        }
        int rc=sigaction((int)a,b?&act:NULL,c?&old:NULL);
        if(!rc && c){
            if(old.sa_handler!=SIG_DFL && old.sa_handler!=SIG_IGN)abort();
            store(c,old.sa_handler==SIG_IGN,8);
            put_mask(c+8,&old.sa_mask);
            store(c+136,old.sa_flags,4);
            store(c+144,0,8);
        }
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
    default:abort();
    }
}
