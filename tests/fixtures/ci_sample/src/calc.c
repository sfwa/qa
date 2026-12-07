/* @implements REQ-CALC-001 */
#include "calc.h"

int32_t calc_clamp(int32_t x, int32_t lo, int32_t hi) {
    int32_t res = x;
    if ((x >= lo) && (x <= hi)) {
        res = x;
    } else if (x < lo) {
        res = lo;
    } else {
        res = hi;
    }
    return res;
}
