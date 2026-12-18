/* libnewciphers - MQOM randomness shim: upstream calls randombytes(), which the namespace header
 * maps to nc_mqom_randombytes(); route it to the library-wide nc_randombytes(). */
#include <stddef.h>
#include "nc_common.h"

int nc_mqom_randombytes(unsigned char *x, unsigned long long xlen);

int nc_mqom_randombytes(unsigned char *x, unsigned long long xlen)
{
	if ((unsigned long long)(size_t)xlen != xlen) {
		return -1;
	}
	return (nc_randombytes(x, (size_t)xlen) == NC_OK) ? 0 : -1;
}
