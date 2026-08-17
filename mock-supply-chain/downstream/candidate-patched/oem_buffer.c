#include <stddef.h>

#define VENDOR_SUCCESS 0
#define VENDOR_RANGE_ERROR -1

int oem_copy_byte(char *dst, const char *src, int index, int size)
{
    /* Candidate propagated fix from upstream patch. */
    if (index < 0 || index >= size) {
        return VENDOR_RANGE_ERROR;
    }
    dst[index] = src[index];
    return VENDOR_SUCCESS;
}
