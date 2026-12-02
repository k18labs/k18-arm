#include "service.h"

#include <stddef.h>
#include <stdint.h>

#include "crypto.h"
#include "http.h"
#include "net.h"
#include "smp.h"
#include "tls.h"
#include "virtio.h"

enum {
    SERVICE_TLS_PORT = 443,
    SERVICE_HTTP_PORT = 80,
    /* TLS identity caps the certificate body at 8 KiB; this leaves >8 KiB for framing. */
    SERVICE_FLIGHT_CAP = 16640,
    SERVICE_RECORD_PLAIN = 1024,
    SERVICE_RECORD_CAP = SERVICE_RECORD_PLAIN + 32,
    SERVICE_TCP_CHUNK = 2000,
    SERVICE_RANDOM_SEED_SIZE = 32,
    SERVICE_HTTP_REQUEST_TIMEOUT_MS = 5000,
    SERVICE_TLS_HANDSHAKE_TIMEOUT_MS = 15000,
    SERVICE_RESPONSE_STALL_TIMEOUT_MS = 15000
};

enum service_tx_kind { SERVICE_TX_NONE, SERVICE_TX_FLIGHT, SERVICE_TX_RECORD };
enum { SERVICE_JOB_TLS_FEED = 1 };

struct service_connection {
    struct arm_tls13_stream tls;
    struct http_response_view response;
    uint32_t generation;
    uint32_t response_acknowledged;
    uint64_t tls_handshake_deadline;
    uint64_t http_request_deadline;
    uint64_t response_progress_deadline;
    uint16_t local_port;
    uint8_t active, is_tls, response_active, response_progress_armed;
    uint8_t closing, close_started, tx_kind, tls_busy;
    uint8_t request[HTTP_REQUEST_MAX_SIZE];
    size_t request_len;
    uint8_t input[ARM_TLS13_STREAM_INPUT_MAX];
    size_t input_len;
    uint8_t flight[SERVICE_FLIGHT_CAP];
    size_t flight_len, flight_offset;
    uint8_t record[SERVICE_RECORD_CAP];
    size_t record_len, record_offset;
    size_t response_offset;
};

static struct service_connection connections[NET_TCP_SLOTS];
struct service_worker_context {
    const uint8_t *identity;
    size_t identity_len;
};
static struct service_worker_context tls_worker_context;
static struct http_site packed_site;
static uint8_t network_input[ARM_TLS13_STREAM_INPUT_MAX];
static uint8_t cookie_key[32];
static uintptr_t service_uart;
static uint8_t lease_reported;

static void service_log(const char *message)
{
    volatile uint32_t *flags=(volatile uint32_t *)(service_uart+0x18u);
    volatile uint32_t *data=(volatile uint32_t *)service_uart;
    while (*message) {
        unsigned limit=1000000;
        while ((*flags&(1u<<5))&&--limit) { }
        if (limit) *data=(uint8_t)*message;
        ++message;
    }
}

static void secure_zero(void *memory, size_t length)
{
    volatile uint8_t *p = (volatile uint8_t *)memory;
    while (length--) *p++ = 0;
}

static bool random_bytes(uint8_t *output, size_t length)
{
    return arm_drbg_generate(output, length);
}

static void reset_connection(struct service_connection *connection)
{
    arm_tls13_stream_reset(&connection->tls);
    secure_zero(connection->request, sizeof(connection->request));
    secure_zero(connection->input, sizeof(connection->input));
    secure_zero(connection->flight, sizeof(connection->flight));
    secure_zero(connection->record, sizeof(connection->record));
    connection->generation = 0;
    connection->tls_handshake_deadline = 0;
    connection->http_request_deadline = 0;
    connection->response_progress_deadline = 0;
    connection->response_acknowledged = 0;
    connection->response_progress_armed = 0;
    connection->local_port = 0;
    connection->active = 0;
    connection->is_tls = 0;
    connection->response_active = 0;
    connection->closing = 0;
    connection->close_started = 0;
    connection->tx_kind = SERVICE_TX_NONE;
    connection->tls_busy = 0;
    connection->request_len = 0;
    connection->input_len = 0;
    connection->flight_len = connection->flight_offset = 0;
    connection->record_len = connection->record_offset = 0;
    connection->response_offset = 0;
    connection->response.bytes = NULL;
    connection->response.length = connection->response.header_length = 0;
    connection->response.status_code = 0;
    connection->response.close_after_response = 0;
    connection->response.head_only = 0;
}

static bool init_network(const struct platform *platform)
{
    uint8_t mac[6];
    bool found = false;
    for (size_t i = 0; i < platform->device_count; ++i) {
        if (virtio_net_init(&platform->devices[i]) && virtio_net_mac(mac)) {
            found = true;
            break;
        }
    }
    if (!found) return false;

    uint8_t random_values[8];
    if (!random_bytes(cookie_key, sizeof(cookie_key)) ||
        !random_bytes(random_values, sizeof(random_values))) {
        secure_zero(random_values, sizeof(random_values));
        secure_zero(cookie_key, sizeof(cookie_key));
        return false;
    }
    uint32_t xid = ((uint32_t)random_values[0] << 24) |
                   ((uint32_t)random_values[1] << 16) |
                   ((uint32_t)random_values[2] << 8) | random_values[3];
    uint32_t sequence = ((uint32_t)random_values[4] << 24) |
                        ((uint32_t)random_values[5] << 16) |
                        ((uint32_t)random_values[6] << 8) | random_values[7];
    secure_zero(random_values, sizeof(random_values));
    bool ok = net_init(mac, xid, sequence, cookie_key);
    secure_zero(cookie_key, sizeof(cookie_key));
    secure_zero(mac, sizeof(mac));
    return ok;
}

static void request_close(struct service_connection *connection);

static bool begin_response(struct service_connection *connection,
                           const uint8_t *request, size_t request_len)
{
    struct http_response_view response;
    if (!http_respond(&packed_site, request, request_len,
                      connection->is_tls != 0, &response)) return false;
    connection->response = response;
    connection->response_offset = 0;
    connection->response_active = 1;
    connection->http_request_deadline = 0;
    connection->response_progress_deadline = 0;
    connection->response_acknowledged = 0;
    connection->response_progress_armed = 0;
    return true;
}

static bool monitor_response_progress(unsigned slot,
                                      struct service_connection *connection)
{
    size_t pending = 0;
    bool pending_known = net_tcp_tx_pending(slot, &pending);
    bool output_pending = pending_known && pending != 0;
    bool output_active = connection->response_active ||
                         connection->tx_kind != SERVICE_TX_NONE || output_pending;
    if (connection->response_progress_armed && !output_active) {
        if (pending_known) {
            connection->response_progress_armed = 0;
            connection->response_progress_deadline = 0;
        }
    }
    if (!connection->response_progress_armed && !output_active) return true;
    uint32_t acknowledged;
    if (!net_tcp_tx_progress(slot, &acknowledged)) return true;
    uint64_t now = timer_now();
    if (!connection->response_progress_armed) {
        connection->response_acknowledged = acknowledged;
        connection->response_progress_armed = 1;
        connection->response_progress_deadline =
            now + timer_ticks_from_ms(SERVICE_RESPONSE_STALL_TIMEOUT_MS);
    } else if (acknowledged != connection->response_acknowledged) {
        connection->response_acknowledged = acknowledged;
        connection->response_progress_deadline =
            now + timer_ticks_from_ms(SERVICE_RESPONSE_STALL_TIMEOUT_MS);
    }
    if ((int64_t)(now - connection->response_progress_deadline) < 0) return true;
    request_close(connection);
    (void)net_tcp_abort(slot);
    return false;
}

static void request_close(struct service_connection *connection)
{
    connection->closing = 1;
    connection->response_active = 0;
}

static bool queue_record(struct service_connection *connection,
                         const uint8_t *content, size_t content_len,
                         bool close_notify)
{
    size_t record_len = 0;
    bool ok;
    if (close_notify) {
        ok = arm_tls13_server_seal_close_notify(&connection->tls.session,
                                                connection->record,
                                                sizeof(connection->record),
                                                &record_len);
    } else {
        ok = arm_tls13_server_seal_application(&connection->tls.session,
                                               connection->record,
                                               sizeof(connection->record),
                                               &record_len, content, content_len);
    }
    if (!ok || !record_len) return false;
    connection->record_len = record_len;
    connection->record_offset = 0;
    connection->tx_kind = SERVICE_TX_RECORD;
    return true;
}

static bool flush_flight(unsigned slot, struct service_connection *connection)
{
    while (connection->flight_offset < connection->flight_len) {
        size_t remaining = connection->flight_len - connection->flight_offset;
        size_t chunk = remaining > SERVICE_TCP_CHUNK ? SERVICE_TCP_CHUNK : remaining;
        if (!net_tcp_write(slot, connection->flight + connection->flight_offset, chunk))
            return false;
        connection->flight_offset += chunk;
    }
    secure_zero(connection->flight, connection->flight_len);
    connection->flight_len = connection->flight_offset = 0;
    connection->tx_kind = SERVICE_TX_NONE;
    return true;
}

static bool flush_record(unsigned slot, struct service_connection *connection)
{
    if (connection->record_offset < connection->record_len &&
        !net_tcp_write(slot, connection->record + connection->record_offset,
                       connection->record_len - connection->record_offset))
        return false;
    secure_zero(connection->record, connection->record_len);
    connection->record_len = connection->record_offset = 0;
    connection->tx_kind = SERVICE_TX_NONE;
    return true;
}

static bool flush_response(unsigned slot, struct service_connection *connection)
{
    if (!connection->response_active) return true;
    if (connection->is_tls) {
        if (connection->tx_kind == SERVICE_TX_RECORD) {
            if (!flush_record(slot, connection)) return false;
        }
        if (connection->response_offset < connection->response.length) {
            size_t remaining = connection->response.length - connection->response_offset;
            size_t chunk = remaining > SERVICE_RECORD_PLAIN
                         ? SERVICE_RECORD_PLAIN : remaining;
            if (!queue_record(connection,
                              connection->response.bytes + connection->response_offset,
                              chunk, false)) {
                request_close(connection);
                return false;
            }
            connection->response_offset += chunk;
            return flush_record(slot, connection);
        }
    } else {
        while (connection->response_offset < connection->response.length) {
            size_t remaining = connection->response.length - connection->response_offset;
            size_t chunk = remaining > SERVICE_TCP_CHUNK ? SERVICE_TCP_CHUNK : remaining;
            if (!net_tcp_write(slot, connection->response.bytes + connection->response_offset,
                               chunk)) return false;
            connection->response_offset += chunk;
        }
    }

    connection->response_active = 0;
    if (connection->response.close_after_response) connection->closing = 1;
    if (!connection->is_tls) connection->closing = 1;
    if (connection->closing && connection->is_tls && !connection->close_started) {
        connection->close_started = 1;
        if (!queue_record(connection, NULL, 0, true)) return false;
        return flush_record(slot, connection);
    }
    if (connection->closing) (void)net_tcp_close(slot);
    else {
        secure_zero(connection->request, sizeof(connection->request));
        connection->request_len = 0;
        connection->response_offset = 0;
    }
    return true;
}

static void store_flight(struct service_connection *connection, size_t length)
{
    if (!length || length > sizeof(connection->flight)) {
        request_close(connection);
        return;
    }
    connection->flight_len = length;
    connection->flight_offset = 0;
    connection->tx_kind = SERVICE_TX_FLIGHT;
}

/* Only the boot CPU or the owning TLS worker may call this for a connection. */
static enum arm_tls13_stream_event process_tls_input(
    struct service_connection *connection, const uint8_t *identity,
    size_t identity_len, const uint8_t *input, size_t input_len)
{
    size_t flight_len=0, application_len=0;
    enum arm_tls13_stream_event event=arm_tls13_stream_feed(
        &connection->tls,identity,identity_len,input,input_len,
        connection->flight,sizeof(connection->flight),&flight_len,
        connection->request+connection->request_len,
        sizeof(connection->request)-connection->request_len,&application_len);
    if(connection->tls.session.state==ARM_TLS13_SESSION_ESTABLISHED) {
        connection->tls_handshake_deadline=0;
        if(!connection->request_len&&!connection->http_request_deadline)
            connection->http_request_deadline=
                timer_now()+timer_ticks_from_ms(SERVICE_HTTP_REQUEST_TIMEOUT_MS);
    }
    if(event==ARM_TLS13_EVENT_SERVER_FLIGHT) {
        store_flight(connection,flight_len);
    } else if(event==ARM_TLS13_EVENT_FATAL_ALERT&&flight_len) {
        store_flight(connection,flight_len);
        connection->closing=1;
        connection->close_started=1;
    } else if(event==ARM_TLS13_EVENT_APPLICATION) {
        if(!connection->request_len)
            connection->http_request_deadline=
                timer_now()+timer_ticks_from_ms(SERVICE_HTTP_REQUEST_TIMEOUT_MS);
        if(!application_len||application_len>sizeof(connection->request)-connection->request_len) {
            request_close(connection);
        } else {
            connection->request_len+=application_len;
            if(!begin_response(connection,connection->request,connection->request_len)&&
               connection->request_len==sizeof(connection->request))request_close(connection);
        }
    } else if(event==ARM_TLS13_EVENT_PEER_CLOSED||event==ARM_TLS13_EVENT_ERROR) {
        connection->closing=1;
    }
    return event;
}

static void run_tls_slot(unsigned slot, struct service_connection *connection,
                         const uint8_t *identity, size_t identity_len,
                         bool peer_closed, bool use_workers)
{
    if(connection->tls_busy)return;
    if(!monitor_response_progress(slot,connection))return;
    uint64_t now=timer_now();
    bool handshake_expired=connection->tls_handshake_deadline&&
        (int64_t)(now-connection->tls_handshake_deadline)>=0;
    bool request_expired=connection->http_request_deadline&&
        connection->tls.session.state==ARM_TLS13_SESSION_ESTABLISHED&&
        !connection->response_active&&
        (int64_t)(now-connection->http_request_deadline)>=0;
    if(handshake_expired||request_expired) {
        request_close(connection);
        (void)net_tcp_abort(slot);
        return;
    }
    if (connection->tx_kind == SERVICE_TX_FLIGHT) {
        (void)flush_flight(slot, connection);
        return;
    }
    if (connection->tx_kind == SERVICE_TX_RECORD) {
        (void)flush_record(slot, connection);
        return;
    }
    if (connection->response_active) {
        (void)flush_response(slot, connection);
        return;
    }
    if (connection->closing) {
        if (!connection->close_started && connection->tls.session.state == ARM_TLS13_SESSION_ESTABLISHED) {
            connection->close_started = 1;
            if (queue_record(connection, NULL, 0, true)) (void)flush_record(slot, connection);
        } else {
            (void)net_tcp_close(slot);
        }
        return;
    }

    size_t input_len=connection->input_len;
    if(!use_workers||!input_len) {
        size_t received=net_tcp_read(slot,network_input,sizeof(network_input));
        if(use_workers&&received) {
            if(received>sizeof(connection->input)) {
                secure_zero(network_input,received);request_close(connection);return;
            }
            for(size_t i=0;i<received;i++)connection->input[i]=network_input[i];
            connection->input_len=received;
            input_len=received;
            secure_zero(network_input,received);
        } else if(!use_workers) input_len=received;
    }
    if (input_len) service_log("K18 ARM TLS bytes\r\n");
    if(input_len) {
        if(!use_workers) {
            enum arm_tls13_stream_event event=process_tls_input(
                connection,identity,identity_len,network_input,input_len);
            secure_zero(network_input,input_len);
            if(event!=ARM_TLS13_EVENT_NEED_MORE)
                service_log(event==ARM_TLS13_EVENT_SERVER_FLIGHT?"K18 ARM TLS flight\r\n":
                    event==ARM_TLS13_EVENT_ESTABLISHED?"K18 ARM TLS established\r\n":
                    event==ARM_TLS13_EVENT_APPLICATION?"K18 ARM TLS application\r\n":
                    event==ARM_TLS13_EVENT_FATAL_ALERT?"K18 ARM TLS alert\r\n":
                    event==ARM_TLS13_EVENT_PEER_CLOSED?"K18 ARM TLS peer closed\r\n":
                    "K18 ARM TLS error\r\n");
        }
    }
    if(use_workers&&(connection->input_len||connection->tls.pending_len)) {
        unsigned worker=smp_connection_worker(slot);
        if(worker==SMP_NO_WORKER) { request_close(connection);return; }
        struct smp_job job={0};
        job.connection=(uint16_t)slot;
        job.generation=(uint16_t)connection->generation;
        job.flags=SERVICE_JOB_TLS_FEED;
        job.length=(uint16_t)connection->input_len;
        for(size_t i=0;i<connection->input_len;i++)job.bytes[i]=connection->input[i];
        connection->tls_busy=1;
        if(!smp_submit_job(worker,&job))connection->tls_busy=0;
        secure_zero(&job,sizeof(job));
        return;
    }
    if (peer_closed) connection->closing = 1;
}

static void run_plain_slot(unsigned slot, struct service_connection *connection,
                           bool peer_closed)
{
    if(!monitor_response_progress(slot,connection))return;
    if (connection->response_active) {
        (void)flush_response(slot, connection);
        return;
    }
    if (connection->closing) {
        (void)net_tcp_close(slot);
        return;
    }
    if (connection->http_request_deadline &&
        (int64_t)(timer_now() - connection->http_request_deadline) >= 0) {
        request_close(connection);
        (void)net_tcp_abort(slot);
        return;
    }
    size_t received = net_tcp_read(slot, network_input, sizeof(network_input));
    if (received) {
        if (received > sizeof(connection->request) - connection->request_len) {
            request_close(connection);
            secure_zero(network_input, received);
            return;
        }
        for (size_t i = 0; i < received; ++i)
            connection->request[connection->request_len + i] = network_input[i];
        connection->request_len += received;
        secure_zero(network_input, received);
        if (begin_response(connection, connection->request, connection->request_len)) {
            if (monitor_response_progress(slot, connection))
                (void)flush_response(slot, connection);
        } else if (connection->request_len == sizeof(connection->request)) {
            request_close(connection);
        }
    } else if (peer_closed) {
        connection->closing = 1;
        (void)net_tcp_close(slot);
    }
}

static void tls_worker(unsigned cpu, void *context)
{
    const struct service_worker_context *worker_context=context;
    for(;;) {
        struct smp_job job={0};
        if(!smp_take_job(cpu,&job)) { smp_wait_for_work();continue; }
        struct smp_completion completion={0};
        completion.connection=job.connection;
        completion.generation=job.generation;
        completion.status=0;
        if(job.flags==SERVICE_JOB_TLS_FEED&&job.connection<NET_TCP_SLOTS&&
           job.length<=SMP_JOB_DATA_SIZE) {
            struct service_connection *connection=&connections[job.connection];
            if(connection->active&&connection->is_tls&&connection->tls_busy&&
               (uint16_t)connection->generation==job.generation) {
                enum arm_tls13_stream_event event=process_tls_input(
                    connection,worker_context->identity,worker_context->identity_len,
                    job.bytes,job.length);
                completion.status=(uint16_t)((int)event+2);
            }
        }
        secure_zero(&job,sizeof(job));
        while(!smp_submit_completion(cpu,&completion))
            __asm__ volatile("yield" ::: "memory");
        secure_zero(&completion,sizeof(completion));
    }
}

static void collect_tls_completions(void)
{
    unsigned cpu;
    struct smp_completion completion;
    while(smp_take_completion(&cpu,&completion)) {
        if(completion.connection<NET_TCP_SLOTS) {
            struct service_connection *connection=&connections[completion.connection];
            if(connection->active&&connection->tls_busy&&
               (uint16_t)connection->generation==completion.generation&&
               smp_connection_worker(completion.connection)==cpu) {
                connection->tls_busy=0;
                secure_zero(connection->input,sizeof(connection->input));
                connection->input_len=0;
                if(completion.status>=2) {
                    enum arm_tls13_stream_event event=(enum arm_tls13_stream_event)
                        ((int)completion.status-2);
                    if(event!=ARM_TLS13_EVENT_NEED_MORE)
                        service_log(event==ARM_TLS13_EVENT_SERVER_FLIGHT?"K18 ARM TLS flight\r\n":
                            event==ARM_TLS13_EVENT_ESTABLISHED?"K18 ARM TLS established\r\n":
                            event==ARM_TLS13_EVENT_APPLICATION?"K18 ARM TLS application\r\n":
                            event==ARM_TLS13_EVENT_FATAL_ALERT?"K18 ARM TLS alert\r\n":
                            event==ARM_TLS13_EVENT_PEER_CLOSED?"K18 ARM TLS peer closed\r\n":
                            "K18 ARM TLS error\r\n");
                } else request_close(connection);
            }
        }
        secure_zero(&completion,sizeof(completion));
    }
}

bool service_run(struct boot_info *info, const struct platform *platform,
                 uint8_t entropy_seed[32])
{
    if (!entropy_seed) return false;
    if (!info || !platform || !info->site_base || !info->site_size ||
        info->site_size > HTTP_SITE_MAX_SIZE || !info->identity_base ||
        !info->identity_size || info->identity_size > 8u + 32u + 4u + ARM_TLS13_IDENTITY_MAX_CERT_BODY) {
        secure_zero(entropy_seed, SERVICE_RANDOM_SEED_SIZE);
        return false;
    }

    service_uart=(uintptr_t)platform->uart;
    if (!arm_crypto_platform_init(entropy_seed)) {
        secure_zero(entropy_seed, SERVICE_RANDOM_SEED_SIZE);
        return false;
    }
    secure_zero(entropy_seed, SERVICE_RANDOM_SEED_SIZE);

    const uint8_t *identity = (const uint8_t *)(uintptr_t)info->identity_base;
    size_t identity_len = (size_t)info->identity_size;
    const void *site_bytes = (const void *)(uintptr_t)info->site_base;
    if (!arm_tls13_identity_validate(identity, identity_len) ||
        !http_site_init(&packed_site, site_bytes, (size_t)info->site_size) ||
        platform->cpu_count==0||platform->cpu_count>SMP_MAX_CPUS) return false;

    bool use_workers=false;
    tls_worker_context.identity=identity;
    tls_worker_context.identity_len=identity_len;
    if(platform->cpu_count>1) {
        if(!smp_start(platform,tls_worker,&tls_worker_context))return false;
        uint64_t deadline=timer_now()+timer_ticks_from_ms(10000);
        while(smp_online_count()<platform->cpu_count&&
              (int64_t)(timer_now()-deadline)<0)
            __asm__ volatile("yield" ::: "memory");
        if(smp_online_count()!=platform->cpu_count)return false;
        use_workers=true;
        service_log("K18 ARM SMP workers ready\r\n");
    }
    if(!init_network(platform))return false;

    for (unsigned i = 0; i < NET_TCP_SLOTS; ++i) reset_connection(&connections[i]);
    service_log("K18 ARM service ready\r\n");
    for (;;) {
        net_poll();
        if(use_workers)collect_tls_completions();
        if (!lease_reported && net_address(NULL,NULL,NULL)) {
            lease_reported=1;
            service_log("K18 ARM service DHCP bound\r\n");
        }
        for (unsigned slot = 0; slot < NET_TCP_SLOTS; ++slot) {
            uint32_t generation;
            bool connected, peer_closed;
            uint16_t local_port;
            if (!net_tcp_slot_info(slot, &generation, &connected, &peer_closed) ||
                !net_tcp_local_port(slot, &local_port)) continue;
            struct service_connection *connection = &connections[slot];
            if (!connected) {
                if (connection->active&&!connection->tls_busy) reset_connection(connection);
                continue;
            }
            if (!generation || (local_port != SERVICE_TLS_PORT && local_port != SERVICE_HTTP_PORT)) {
                (void)net_tcp_close(slot);
                continue;
            }
            if(connection->tls_busy&&connection->generation!=generation) {
                (void)net_tcp_close(slot);
                continue;
            }
            if (!connection->active || connection->generation != generation) {
                reset_connection(connection);
                arm_tls13_stream_init(&connection->tls);
                connection->active = 1;
                connection->generation = generation;
                connection->local_port = local_port;
                connection->is_tls = local_port == SERVICE_TLS_PORT;
                if (connection->is_tls)
                    connection->tls_handshake_deadline =
                        timer_now() + timer_ticks_from_ms(SERVICE_TLS_HANDSHAKE_TIMEOUT_MS);
                else
                    connection->http_request_deadline =
                        timer_now() + timer_ticks_from_ms(SERVICE_HTTP_REQUEST_TIMEOUT_MS);
                service_log(connection->is_tls ? "K18 ARM service TLS slot\r\n"
                                               : "K18 ARM service HTTP slot\r\n");
            }
            if (connection->is_tls)
                run_tls_slot(slot, connection, identity, identity_len, peer_closed,use_workers);
            else
                run_plain_slot(slot, connection, peer_closed);
        }
        __asm__ volatile("yield" ::: "memory");
    }
}
