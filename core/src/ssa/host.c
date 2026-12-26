// Minimal hosted SysV environment. Translate all pointers before libc sees
// them. There are no calls through guest addresses or guest format strings.
#include <unistd.h>
#include <fcntl.h>
#include <sys/random.h>
#define ARGS 0x30000000ULL
#define TLS 0x40000000ULL
static unsigned char args_area[1048576], tls_area[4096];
static U cursor, saved_env;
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
static void init_state(U *s,const U *a){
    s[8]=a[0];s[7]=a[1];s[3]=a[2];s[5]=STACK+65528;s[22]=TLS;
}
static U invoke(U *s,unsigned service){
    U a=s[8],b=s[7],c=s[3],result=0;
    errno=(int)load(TLS+128,4);
    switch(service){
    case 1: result=(U)read((int)a,range(b,c,1),c);break;
    case 2: result=(U)write((int)a,range(b,c,0),c);break;
    case 3:
        if(b!=O_RDONLY && b!=(O_RDONLY|O_CLOEXEC))abort();
        result=(U)open(string_at(a),(int)b);break;
    case 4: result=(U)close((int)a);break;
    case 5: result=TLS+128;break;
    case 6: perror(a?string_at(a):NULL);break;
    case 7: result=strlen(string_at(a));break;
    case 8: result=(uint32_t)strcmp(string_at(a),string_at(b));break;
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
    case 19: result=(uint32_t)strncmp(string_at(a),string_at(b),c);break;
    default: abort();
    }
    store(TLS+128,(unsigned)errno,4);
    s[1]=result;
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
    store(STACK+65528,STOP,8);
    copies_left=50000000;
    U args[6]={(U)argc,ARGS,saved_env};
    return (int)recovered(args);
}
