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
    if (write(1, buf, 64) != 64) return 2;
    // Mix wraparound arithmetic with signed and unsigned saturation.
    __m256i out[] = {
        _mm256_packs_epi16(lo,hi), _mm256_packus_epi16(hi,lo),
        _mm256_packs_epi32(lo,hi), _mm256_packus_epi32(hi,lo),
        _mm256_add_epi8(lo,hi), _mm256_sub_epi8(lo,hi),
        _mm256_add_epi16(lo,hi), _mm256_sub_epi16(lo,hi),
        _mm256_mullo_epi16(lo,hi),
    };
    if (write(1, out, sizeof out) != sizeof out) return 3;
    __m256i delta = _mm256_sub_epi8(lo, hi);
    int masks[] = { _mm256_movemask_epi8(delta),
                    _mm256_movemask_ps(_mm256_castsi256_ps(delta)),
                    _mm256_movemask_pd(_mm256_castsi256_pd(delta)) };
    return write(1, masks, sizeof masks) != sizeof masks;
}
