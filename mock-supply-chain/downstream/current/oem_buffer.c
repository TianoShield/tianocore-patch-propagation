#include <stddef.h>

#define VENDOR_SUCCESS 0
#define VENDOR_RANGE_ERROR -1

int oem_copy_byte(char *dst, const char *src, int index, int size)
{
    /* Downstream naming/logging differs, but the vulnerable data flow is equivalent. */
    dst[index] = src[index];
    return VENDOR_SUCCESS;
}
