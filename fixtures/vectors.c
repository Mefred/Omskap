#include <immintrin.h>
#include <unistd.h>

// A stripped application exercising packed arithmetic and unaligned I/O.
int main(void) {
    unsigned char buf[64] = {0};
    if (read(0, buf, 64) < 0) return 1;
    __m256i lo = _mm256_loadu_si256((void *)buf);
    __m256i hi = _mm256_loadu_si256((void *)(buf+32));
    __m256i sum = _mm256_add_epi32(lo, hi);
    _mm256_storeu_si256((void *)buf, _mm256_mullo_epi32(lo, sum));
    __m256 a = _mm256_castsi256_ps(lo);
    __m256 b = _mm256_castsi256_ps(hi);
    _mm256_storeu_ps((float *)(buf+32), _mm256_add_ps(a,b));
    return write(1, buf, 64) != 64;
}
