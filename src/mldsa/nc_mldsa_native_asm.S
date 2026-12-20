/* libnewciphers - ML-DSA: the assembly of the native build of mldsa-native v2.1.0.
 *
 * One assembly unit for all three parameter sets: upstream mldsa_native_asm.S included once with
 * MLD_CONFIG_MULTILEVEL_WITH_SHARED (upstream examples/monolithic_build_multilevel_native,
 * Makefile: ASMFLAGS = -DMLD_CONFIG_MULTILEVEL_WITH_SHARED). The routines do not depend on the
 * parameter set; 44 is named because upstream's headers require a set to be configured.
 *
 * The configuration (nc_mldsa_config.h, NC_MLDSA_NATIVE_BUILD) is the one of nc_mldsa_native.c,
 * so the assembly defines exactly the routines that file calls, under the same namespace prefix
 * (global labels nc_mldsa_nup_<routine>, with a leading underscore on Apple targets). Upstream
 * guards every file by its architecture and backend macros: on a target without a native backend
 * this unit assembles to an empty object. */
#include "nc_mldsa_internal.h"

#if NC_MLDSA_HAVE_NATIVE
#define NC_MLDSA_NATIVE_BUILD
#define MLD_CONFIG_FILE "nc_mldsa_config.h"
#define MLD_CONFIG_MULTILEVEL_WITH_SHARED
#define MLD_CONFIG_PARAMETER_SET 44
#include "mldsa_native_asm.S"
#endif

/* A non-executable stack for this object on ELF targets, also when it is empty (the upstream
 * files mark their own objects; an object without the note would make the linker assume an
 * executable stack for the whole program). */
#if defined(__ELF__)
.section .note.GNU-stack,"",%progbits
#endif
