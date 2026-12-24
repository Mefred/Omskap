__attribute__((noinline)) unsigned mix(unsigned x,unsigned y){return (x^y)*33u+7u;}
unsigned accumulate(unsigned x,unsigned seed,unsigned n) {
    unsigned total=seed;
    for(unsigned i=0;i<(n&63);++i) total=mix(total,x+i);
    return total;
}
unsigned transform(unsigned *data, unsigned count, unsigned bias){
    unsigned sum=0;
    for(unsigned i=0;i<(count&63);++i){
        unsigned x=data[i]+bias;
        if(x&1) x=x*3+1; else x>>=1;
        data[i]=x;
        sum+=x;
    }
    return sum;
}

unsigned long wide(unsigned long a, unsigned long b, unsigned long c,
                   unsigned long d, unsigned long e, unsigned long f) {
    __uint128_t x = ((__uint128_t)a << 64) | b;
    __uint128_t y = ((__uint128_t)c << 64) | d;
    long product;
    unsigned overflow = __builtin_mul_overflow((long)e, (long)f, &product);
    return ((x + y) >> 64) ^ ((x - y) >> 64) ^ (unsigned long)product ^ overflow;
}
