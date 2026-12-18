/**
 * @file ct_opaque.h
 * @brief Optimization barrier for constant-time masks
 *
 * A mask such as -(x & 1) is known to the compiler to be 0 or all ones, so it can turn mask & y into a select, and the
 * select into a branch on x. Passing the mask through CT_OPAQUE before using it hides its value from the optimizer.
 * Declare the variable with CT_VOLATILE, so that the fallback without inline assembly keeps it opaque too.
 */

#ifndef HQC_CT_OPAQUE_H
#define HQC_CT_OPAQUE_H

#if defined(__GNUC__) || defined(__clang__)
#define CT_VOLATILE                               ///< Not needed: CT_OPAQUE hides the value
#define CT_OPAQUE(var) __asm__("" : "+r"(var) :)  ///< Hides the value of var from the optimizer, emits no code
#else
#define CT_VOLATILE     volatile  ///< Fallback: the value is kept opaque by volatile
#define CT_OPAQUE(var)            ///< Fallback: no-op
#endif

#endif  // HQC_CT_OPAQUE_H
