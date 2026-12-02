#ifndef K18_SERVICE_H
#define K18_SERVICE_H

#include <stdbool.h>
#include "boot_info.h"
#include "platform.h"
#include <stdint.h>

/* Initialize the runtime and serve forever. Returns false if secure startup fails. */
bool service_run(struct boot_info *info, const struct platform *platform,
                 uint8_t entropy_seed[32]);

#endif
