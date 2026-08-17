#include <stddef.h>

int vendor_copy_byte(char *dst, const char *src, int index, int size)
{
    dst[index] = src[index];
    return 0;
}
