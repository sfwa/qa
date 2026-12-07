#include "calc.h"

/* @verifies REQ-HLR-001, REQ-CALC-001 [normal, robustness] (test_calc) */
int main(void) {
    if (calc_clamp(5, 0, 10) != 5) {
        return 1;
    }
    if (calc_clamp(-3, 0, 10) != 0) {
        return 2;
    }
    if (calc_clamp(15, 0, 10) != 10) {
        return 3;
    }
    return 0;
}
