#include "memfdbus.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv)
{
    /* The header is invalid only where text_len + 1 wraps; elsewhere the body is just cut short. */
    const int wraps = SIZE_MAX <= UINT32_MAX;
    struct memfdbus_error err = {0};
    struct memfdbus_object object;
    struct memfdbus_list list;
    int empty;
    int ret;

    if (argc != 3) {
        fprintf(stderr, "usage: api_text_len list|get SOCKET\n");
        return 1;
    }

    if (strcmp(argv[1], "list") == 0) {
        ret = memfdbus_list(argv[2], &list, &err);
        empty = !list.text && !list.len;
    } else {
        ret = memfdbus_get_fd(argv[2], 1, NULL, &object, &err);
        empty = object.fd < 0 && !object.name;
    }
    if (ret != MEMFDBUS_RESULT_ERROR || err.code != MEMFDBUS_RESULT_ERROR ||
        (err.sys_errno == EPROTO) != wraps || !empty) {
        fprintf(stderr, "expected ERROR%s and empty output, got %d/%d (%s)\n",
                wraps ? "/EPROTO" : " other than EPROTO",
                ret, err.sys_errno, memfdbus_error_message(&err));
        return 1;
    }
    return 0;
}
