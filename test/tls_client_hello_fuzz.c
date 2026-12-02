#include "tls.h"

/* libFuzzer entry point for the bounded ClientHello parser. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    struct arm_tls13_client_hello parsed;
    uint8_t alert_description = 0;
    (void)arm_tls13_parse_client_hello_ex(data, size, &parsed,
                                         &alert_description);
    return 0;
}
