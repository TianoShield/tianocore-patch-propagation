#include <stddef.h>

int vendor_copy_byte(char *dst, const char *src, int index, int size)
{
    if (index < 0 || index >= size) {
        return -1;
    }
    dst[index] = src[index];
    return 0;
}
