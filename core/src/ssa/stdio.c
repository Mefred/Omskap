// Opaque values in the guest image never expose FILE or other host pointers.
static const char *string_at(U);
static unsigned char *range(U,U,int);
#define STREAM_BASE 0x50000000ULL
static FILE *streams[64];
static FILE *stream(U handle) {
    U index=handle-STREAM_BASE;
    if(index>=64 || !streams[index])abort();
    return streams[index];
}
static U open_stream(U path,U mode) {
    const char *m=string_at(mode);
    if(strcmp(m,"r") && strcmp(m,"rb") && strcmp(m,"w") && strcmp(m,"wb")
       && strcmp(m,"a") && strcmp(m,"ab"))abort();
    for(U i=3;i<64;i++)if(!streams[i]){
        streams[i]=fopen(string_at(path),m);
        return streams[i]?STREAM_BASE+i:0;
    }
    errno=EMFILE;
    return 0;
}
static U extent(U size,U count){
    if(size && count>16777216/size)abort();
    return size*count;
}
// SysV GP arguments continue above the guest return address after R9.
static U argument(U *s,unsigned i){
    static const unsigned slots[]={8,7,3,2,9,10};
    if(i>=64)abort();
    return i<6?s[slots[i]]:load(s[5]+8*(i-5),8);
}
// Parse a restricted format language. Only constant format strings reach
// libc. Pointers are translated before use, including precision-limited %s.
static int formatted(U *s,FILE *out,unsigned index){
    const char *p=string_at(argument(s,index++));
    int total=0;
    while(*p){
        if(*p=='%')++p;
        else {
            if(fputc(*p++,out)==EOF)return -1;
            ++total;
            continue;
        }
        if(*p=='%'){
            if(fputc(*p++,out)==EOF)return -1;
            ++total;
            continue;
        }
        int zero=*p=='0',width=0,precision=-1;
        while(*p>='0' && *p<='9'){
            width=width*10+(*p++-'0');
            if(width>4096)abort();
        }
        if(*p=='.'){
            p++;
            if(*p=='*'){
                ++p;
                precision=(int)argument(s,index++);
            }else{
                precision=0;
                while(*p>='0' && *p<='9'){
                    precision=precision*10+(*p++-'0');
                    if(precision>1048576)abort();
                }
            }
        }
        int wide=*p=='l'||*p=='z';
        if(wide){
            char length=*p++;
            if(length=='l' && *p=='l')++p;
        }
        U value=argument(s,index++);
        int n;
        if(*p=='s' && !wide){
            if(precision<0 || precision>1048576)precision=1048576;
            int len=0;
            while(len<precision && load(value+len,1))++len;
            const char *str=len?(const char *)range(value,len,0):"";
            n=fprintf(out,"%*.*s",width,len,str);
        }else if(*p=='c' && !wide){
            n=fprintf(out,"%*c",width,(int)value);
        }else{
            if(precision>=0)abort();
            unsigned long long x=wide?value:(uint32_t)value;
            long long y=wide?(int64_t)value:(int32_t)value;
            switch(*p){
                case 'i':case 'd':n=fprintf(out,zero?"%0*lld":"%*lld",width,y);break;
                case 'u':n=fprintf(out,zero?"%0*llu":"%*llu",width,x);break;
                case 'x':n=fprintf(out,zero?"%0*llx":"%*llx",width,x);break;
                case 'X':n=fprintf(out,zero?"%0*llX":"%*llX",width,x);break;
                case 'o':n=fprintf(out,zero?"%0*llo":"%*llo",width,x);break;
                default:abort();
            }
        }
        if(n<0)return -1;
        total+=n;
        ++p;
    }
    return total;
}
