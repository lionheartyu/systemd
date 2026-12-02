/* SPDX-License-Identifier: LGPL-2.1-or-later */

/* Some unit tests for the helper functions in timesyncd. */

#include <errno.h>
#include <arpa/inet.h>
#include <math.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <resolv.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/timerfd.h>
#include <sys/timex.h>
#include <sys/types.h>

#include "sd-daemon.h"
#include "sd-messages.h"
#include "alloc-util.h"
#include "bus-polkit.h"
#include "common-signal.h"
#include "dns-domain.h"
#include "event-util.h"
#include "fd-util.h"
#include "format-util.h"
#include "fs-util.h"
#include "list.h"
#include "log.h"
#include "logarithm.h"
#include "macro.h"
#include "network-util.h"
#include "ratelimit.h"
#include "resolve-private.h"
#include "socket-util.h"
#include "string-util.h"
#include "strv.h"
#include "time-util.h"
#include "timesyncd-conf.h"
#include "timesyncd-manager.h"
#include "timesyncd-server.h"
#include "tests.h"
#include "user-util.h"

static int test_touch_file(const char *path, bool parents, usec_t stamp, uid_t uid, gid_t gid, mode_t mode);
static int test_sd_network_get_ntp(char ***ret);
static bool test_network_is_online(void);
static int test_resolve_getaddrinfo(
                sd_resolve *resolve, sd_resolve_query **ret_query,
                const char *node, const char *service, const struct addrinfo *hints,
                sd_resolve_getaddrinfo_handler_t callback, sd_resolve_destroy_t destroy_callback, void *userdata);
static sd_resolve_query *test_sd_resolve_query_unref(sd_resolve_query *q);

/* Compile the manager implementation into this test translation unit so
 * internal event and packet handlers can be exercised with controlled inputs. */
#define bus_manager_emit_ntp_server_changed test_bus_manager_emit_ntp_server_changed
#define touch_file test_touch_file
#define sd_network_get_ntp test_sd_network_get_ntp
#define network_is_online test_network_is_online
#undef resolve_getaddrinfo
#define resolve_getaddrinfo(resolve, ret_query, node, service, hints, callback, destroy_callback, userdata) \
        test_resolve_getaddrinfo(resolve, ret_query, node, service, hints, \
                                 (sd_resolve_getaddrinfo_handler_t) (callback), \
                                 (sd_resolve_destroy_t) (destroy_callback), userdata)
#define sd_resolve_query_unref test_sd_resolve_query_unref
#define static
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmissing-prototypes"
#include "timesyncd-manager.c"
#pragma GCC diagnostic pop
#undef static
#undef sd_resolve_query_unref
#undef resolve_getaddrinfo
#undef network_is_online
#undef sd_network_get_ntp
#undef touch_file
#undef bus_manager_emit_ntp_server_changed

static bool test_fail_server_event;
static bool test_network_online;
static char **test_network_ntp_servers;
static int test_network_ntp_error = -ENODATA;
static int test_touch_file_error;
static unsigned test_touch_file_calls;
static usec_t test_touch_file_stamp;
static sd_resolve_getaddrinfo_handler_t test_resolve_callback;
static void *test_resolve_userdata;
static sd_resolve_query *test_resolve_query;
static unsigned test_resolve_calls;

static int test_touch_file(const char *path, bool parents, usec_t stamp, uid_t uid, gid_t gid, mode_t mode) {
        assert_se(streq(path, CLOCK_FILE));
        test_touch_file_calls++;
        test_touch_file_stamp = stamp;
        return test_touch_file_error;
}

static int test_sd_network_get_ntp(char ***ret) {
        if (test_network_ntp_error < 0)
                return test_network_ntp_error;

        *ret = strv_copy(test_network_ntp_servers);
        return *ret ? 0 : -ENOMEM;
}

static bool test_network_is_online(void) {
        return test_network_online;
}

int bus_manager_emit_ntp_server_changed(Manager *m) {
        if (test_fail_server_event)
                return -ENOMEM;

        return test_bus_manager_emit_ntp_server_changed(m);
}

static int test_resolve_getaddrinfo(
                sd_resolve *resolve, sd_resolve_query **ret_query,
                const char *node, const char *service, const struct addrinfo *hints,
                sd_resolve_getaddrinfo_handler_t callback, sd_resolve_destroy_t destroy_callback, void *userdata) {
        assert_se(streq(service, "123"));
        assert_se(callback);

        test_resolve_callback = callback;
        test_resolve_userdata = userdata;
        test_resolve_calls++;

        /* The query is an opaque sentinel. The matching unref is replaced below. */
        test_resolve_query = (sd_resolve_query*) &test_resolve_query;
        if (ret_query)
                *ret_query = test_resolve_query;

        return 0;
}

static sd_resolve_query *test_sd_resolve_query_unref(sd_resolve_query *q) {
        if (q)
                assert_se(q == test_resolve_query);
        return NULL;
}

static struct timex test_clock_adjtime_last;
static unsigned test_clock_adjtime_calls;
static bool test_clock_adjtime_fail;

/* Keep clock adjustment tests deterministic and prevent this test process from
 * changing the host clock. */
int clock_adjtime(clockid_t clock_id, struct timex *tx) {
        if (clock_id != CLOCK_REALTIME) {
                errno = EINVAL;
                return -1;
        }

        test_clock_adjtime_calls++;
        test_clock_adjtime_last = *tx;

        if (test_clock_adjtime_fail) {
                errno = EPERM;
                return -1;
        }

        tx->freq = 1234;
        return 0;
}

static void assert_server_names(ServerName *head, char **expected) {
        size_t i = 0;

        LIST_FOREACH(names, n, head) {
                assert_se(expected[i]);
                assert_se(streq(n->string, expected[i]));
                i++;
        }

        assert_se(!expected[i]);
}

static int test_time_handler(sd_event_source *source, uint64_t usec, void *userdata) {
        return 0;
}

static ssize_t test_ntp_start_exchange(
                Manager *m, int server_fd, struct ntp_msg *request,
                struct sockaddr_in *client_address, socklen_t *client_address_len) {
        assert_se(manager_begin(m) == 0);
        *client_address_len = sizeof(*client_address);
        return recvfrom(server_fd, request, sizeof(*request), 0,
                        (struct sockaddr*) client_address, client_address_len);
}

static void test_ntp_prepare_manager(Manager *m, ServerName *name, ServerAddress *address) {
        manager_disconnect(m);
        m->current_server_name = name;
        m->current_server_address = address;
        m->pending = false;
        m->exhausted_servers = true;
}

TEST(manager_parse_string) {
        /* Make sure that NTP_SERVERS is configured to something
         * that we can actually parse successfully. */

        _cleanup_(manager_freep) Manager *m = NULL;

        assert_se(manager_new(&m) == 0);

        assert_se(!m->have_fallbacks);
        assert_se(manager_parse_fallback_string(m, "fallback.example.org 192.0.2.1") == 0);
        assert_se(m->have_fallbacks);
        assert_server_names(m->fallback_servers, STRV_MAKE("fallback.example.org", "192.0.2.1"));
        assert_se(manager_parse_fallback_string(m, "ignored.example.org") == 0);
        assert_server_names(m->fallback_servers, STRV_MAKE("fallback.example.org", "192.0.2.1"));

        assert_se(manager_parse_server_string(m, SERVER_SYSTEM,
                                              "time1.example.org time2.example.org axrfav.,avf..ra 12345..123") == 0);
        assert_se(manager_parse_server_string(m, SERVER_SYSTEM, "time1.example.org") == 0);
        assert_server_names(m->system_servers, STRV_MAKE("time1.example.org", "time2.example.org"));
        assert_se(manager_parse_server_string(m, SERVER_SYSTEM, "") == 0);
        assert_se(manager_parse_server_string(m, SERVER_SYSTEM, "broken\\") == -EINVAL);
        assert_server_names(m->system_servers, STRV_MAKE("time1.example.org", "time2.example.org"));
        assert_se(manager_parse_server_string(m, SERVER_LINK, "link.example.org") == 0);
        assert_server_names(m->link_servers, STRV_MAKE("link.example.org"));
}

TEST(config_parse_servers) {
        _cleanup_(manager_freep) Manager *m = NULL;

        assert_se(manager_new(&m) == 0);

        assert_se(config_parse_servers(NULL, "test-timesync.conf", 1, NULL, 0,
                                       "NTP", SERVER_SYSTEM, "one.example.org two.example.org", NULL, m) == 0);
        assert_server_names(m->system_servers, STRV_MAKE("one.example.org", "two.example.org"));

        assert_se(config_parse_servers(NULL, "test-timesync.conf", 2, NULL, 0,
                                       "NTP", SERVER_SYSTEM, "", NULL, m) == 0);
        assert_server_names(m->system_servers, STRV_MAKE_EMPTY);

        assert_se(config_parse_servers(NULL, "test-timesync.conf", 3, NULL, 0,
                                       "NTP", SERVER_SYSTEM, "broken\\", NULL, m) == 0);
        assert_server_names(m->system_servers, STRV_MAKE_EMPTY);

        assert_se(config_parse_servers(NULL, "test-timesync.conf", 4, NULL, 0,
                                       "FallbackNTP", SERVER_FALLBACK, "fallback.example.org", NULL, m) == 0);
        assert_server_names(m->fallback_servers, STRV_MAKE("fallback.example.org"));
}

TEST(manager_parse_config_file) {
        _cleanup_(manager_freep) Manager *m = NULL;

        assert_se(manager_new(&m) == 0);

        /* The host config leaves these options unset, so pre-seeding the
         * Manager exercises validation without writing system configuration. */
        m->poll_interval_min_usec = USEC_PER_SEC;
        m->poll_interval_max_usec = 20 * USEC_PER_SEC;
        m->connection_retry_usec = 0;
        assert_se(manager_parse_config_file(m) >= 0);

        assert_se(m->poll_interval_min_usec == NTP_POLL_INTERVAL_MIN_USEC);
        assert_se(m->poll_interval_max_usec == NTP_POLL_INTERVAL_MAX_USEC);
        assert_se(m->connection_retry_usec == DEFAULT_CONNECTION_RETRY_USEC);

        m->poll_interval_min_usec = 16 * USEC_PER_SEC;
        m->poll_interval_max_usec = 17 * USEC_PER_SEC;
        m->connection_retry_usec = USEC_PER_SEC;
        assert_se(manager_parse_config_file(m) >= 0);

        assert_se(m->poll_interval_min_usec == 16 * USEC_PER_SEC);
        assert_se(m->poll_interval_max_usec == 17 * USEC_PER_SEC);
        assert_se(m->connection_retry_usec == USEC_PER_SEC);
}

TEST(server_name_and_address_lifecycle) {
        _cleanup_(manager_freep) Manager *m = NULL;
        ServerName *system, *fallback, *link, *runtime;
        ServerAddress *a1, *a2;
        union sockaddr_union sa = {
                .in = {
                        .sin_family = AF_INET,
                        .sin_port = htons(123),
                        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
                },
        };

        assert_se(manager_new(&m) == 0);

        assert_se(server_name_new(m, &system, SERVER_SYSTEM, "system.example.org") == 0);
        assert_se(server_name_new(m, &fallback, SERVER_FALLBACK, "fallback.example.org") == 0);
        assert_se(server_name_new(m, &link, SERVER_LINK, "link.example.org") == 0);
        assert_se(server_name_new(m, &runtime, SERVER_RUNTIME, "runtime.example.org") == 0);
        assert_se(m->system_servers == system);
        assert_se(m->fallback_servers == fallback);
        assert_se(m->link_servers == link);
        assert_se(m->runtime_servers == runtime);

        assert_se(sd_event_run(m->event, 0) >= 0);
        assert_se(m->ntp_server_change_mask == 0);
        assert_se(on_deferred_ntp_server(NULL, m) == -ENOMEM); /* empty change mask is rejected */

        sd_event *event = m->event;
        m->event = NULL;
        assert_se(bus_manager_emit_ntp_server_changed(m) == 0);
        m->event = event;

        manager_set_server_name(m, fallback);
        assert_se(m->current_server_name == fallback);

        /* Adding a non-fallback source makes an active fallback obsolete. */
        assert_se(server_name_new(m, NULL, SERVER_SYSTEM, "second.example.org") == 0);
        assert_se(m->current_server_name == NULL);

        assert_se(server_address_new(system, &a1, &sa, sizeof(sa.in)) == 0);
        assert_se(server_address_new(system, NULL, &sa, sizeof(sa.in)) == 0);
        assert_se(server_address_new(system, &a2, &sa, sizeof(sa.in)) == 0);
        assert_se(system->addresses == a1);
        assert_se(a1->addresses_next != NULL);
        assert_se(a1->addresses_next->addresses_next == a2);
        assert_se(a2->addresses_next == NULL);

        manager_set_server_address(m, a1);
        assert_se(m->current_server_address == a1);
        assert_se(m->current_server_name == system);
        manager_set_server_address(m, a1); /* selecting the same address is a no-op */

        /* Clearing an address preserves the selected name. */
        manager_set_server_address(m, NULL);
        assert_se(m->current_server_address == NULL);
        assert_se(m->current_server_name == system);
        manager_set_server_address(m, a1);
        assert_se(server_address_free(a1) == NULL);
        assert_se(m->current_server_address == NULL);
        assert_se(m->current_server_name == system);
        assert_se(server_address_free(NULL) == NULL);

        server_name_flush_addresses(system);
        assert_se(system->addresses == NULL);

        manager_set_server_name(m, system);
        manager_set_server_name(m, system); /* no-op for the already selected name */
        manager_set_server_name(m, NULL);
        assert_se(m->current_server_name == NULL);

        assert_se(server_name_free(NULL) == NULL);
        manager_set_server_name(m, system);
        manager_flush_server_names(m, SERVER_SYSTEM);
        assert_se(m->current_server_name == NULL);
        manager_flush_server_names(m, SERVER_LINK);
        manager_flush_server_names(m, SERVER_FALLBACK);
        manager_flush_server_names(m, SERVER_RUNTIME);
        assert_se(!m->system_servers && !m->link_servers && !m->fallback_servers && !m->runtime_servers);
}

TEST(manager_connection_state) {
        _cleanup_(manager_freep) Manager *m = NULL;
        _cleanup_(sd_event_source_unrefp) sd_event_source *source = NULL;

        assert_se(manager_new(&m) == 0);
        assert_se(!manager_is_connected(m));

        /* No configured server is a clean idle state. */
        assert_se(manager_connect(m) == 0);
        assert_se(!m->current_server_name);
        assert_se(!manager_is_connected(m));

        /* Each actual connection indicator should be sufficient. */
        m->server_socket = 0; /* manager_is_connected() only tests whether it is nonnegative. */
        assert_se(manager_is_connected(m));
        m->server_socket = -EBADF;

        assert_se(sd_event_add_time_relative(m->event, &source, CLOCK_BOOTTIME, USEC_PER_SEC, 0, test_time_handler, NULL) == 0);
        m->event_timer = sd_event_source_ref(source);
        assert_se(manager_is_connected(m));
        manager_disconnect(m);
        assert_se(!manager_is_connected(m));

        m->save_time_interval_usec = USEC_INFINITY;
        assert_se(manager_setup_save_time_event(m) == 0);
        assert_se(!m->event_save_time);
}

TEST(manager_link_server_reconciliation) {
        _cleanup_(manager_freep) Manager *m = NULL;

        assert_se(manager_new(&m) == 0);
        test_network_ntp_error = 0;
        test_network_ntp_servers = strv_new("one.example.org", "two.example.org");
        assert_se(test_network_ntp_servers);
        assert_se(manager_network_read_link_servers(m) == 1);
        assert_server_names(m->link_servers, STRV_MAKE("one.example.org", "two.example.org"));

        strv_free(test_network_ntp_servers);
        test_network_ntp_servers = strv_new("one.example.org", "two.example.org", "one.example.org");
        assert_se(test_network_ntp_servers);
        assert_se(manager_network_read_link_servers(m) == 0);

        strv_free(test_network_ntp_servers);
        test_network_ntp_servers = strv_new("two.example.org");
        assert_se(test_network_ntp_servers);
        assert_se(manager_network_read_link_servers(m) == 1);
        assert_server_names(m->link_servers, STRV_MAKE("two.example.org"));

        strv_free(test_network_ntp_servers);
        test_network_ntp_servers = strv_new("invalid..example.org");
        assert_se(test_network_ntp_servers);
        assert_se(manager_network_read_link_servers(m) == 1);
        assert_se(!m->link_servers);

        test_network_ntp_error = -EIO;
        assert_se(manager_network_read_link_servers(m) == -EIO);
        assert_se(!m->link_servers);

        test_network_ntp_error = -ENODATA;
        strv_free(test_network_ntp_servers);
        test_network_ntp_servers = NULL;
}

TEST(manager_resolver_paths) {
        _cleanup_(manager_freep) Manager *m = NULL;
        char first_string[] = "first.example.org", second_string[] = "second.example.org";
        ServerName second = { .type = SERVER_SYSTEM, .string = second_string };
        ServerName first = {
                .type = SERVER_SYSTEM,
                .string = first_string,
                .names_next = &second,
        };
        struct sockaddr unsupported_address = { .sa_family = AF_UNIX };
        union sockaddr_union address = {
                .in = {
                        .sin_family = AF_INET,
                        .sin_port = htons(123),
                        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
                },
        };
        struct addrinfo unsupported = {
                .ai_family = AF_UNIX,
                .ai_addr = &unsupported_address,
                .ai_addrlen = sizeof(unsupported_address),
        };
        struct addrinfo ipv4 = {
                .ai_family = AF_INET,
                .ai_addr = &address.sa,
                .ai_addrlen = sizeof(address.in),
        };
        ServerName *configured;

        assert_se(manager_new(&m) == 0);

        /* A failed lookup moves to the next configured name. */
        m->current_server_name = &first;
        assert_se(manager_connect(m) == 1);
        assert_se(m->current_server_name == &second);
        assert_se(test_resolve_callback);
        assert_se(test_resolve_callback(test_resolve_query, EAI_NONAME, NULL, test_resolve_userdata) == 0);
        assert_se(!m->current_server_name);

        /* Unsupported address families are skipped while usable results are retained. */
        assert_se(server_name_new(m, &configured, SERVER_SYSTEM, "resolver.example.org") == 0);
        assert_se(manager_connect(m) == 1);
        unsupported.ai_next = &ipv4;
        assert_se(test_resolve_callback(test_resolve_query, 0, &unsupported, test_resolve_userdata) == 0);
        assert_se(configured->addresses);
        assert_se(configured->addresses->sockaddr.sa.sa_family == AF_INET);
        assert_se(m->pending);

        /* If a lookup succeeds but yields no supported addresses, try the host again. */
        manager_disconnect(m);
        server_name_flush_addresses(configured);
        manager_set_server_name(m, NULL);
        m->exhausted_servers = true;
        assert_se(manager_connect(m) == 1);
        m->exhausted_servers = false;
        unsupported.ai_next = NULL;
        assert_se(test_resolve_callback(test_resolve_query, 0, &unsupported, test_resolve_userdata) == 0);
        assert_se(m->event_retry);

        manager_disconnect(m);
        manager_set_server_name(m, NULL);
        manager_flush_server_names(m, SERVER_SYSTEM);
}

TEST(manager_connect_retry_paths) {
        _cleanup_(manager_freep) Manager *m = NULL;
        char current_string[] = "current.example.org";
        ServerName current = { .type = SERVER_SYSTEM, .string = current_string };
        ServerName *runtime;

        assert_se(manager_new(&m) == 0);
        assert_se(server_name_new(m, &runtime, SERVER_RUNTIME, "runtime.example.org") == 0);
        m->current_server_name = &current;
        assert_se(manager_connect(m) == 1);
        assert_se(m->current_server_name == runtime);

        manager_disconnect(m);
        manager_set_server_name(m, NULL);
        manager_flush_server_names(m, SERVER_RUNTIME);

        m->ratelimit.interval = 60 * USEC_PER_SEC;
        m->ratelimit.burst = 1;
        ratelimit_reset(&m->ratelimit);
        assert_se(manager_connect(m) == 0);
        assert_se(manager_connect(m) == 0);
        assert_se(m->event_retry);

        manager_disconnect(m);
        m->event_retry = sd_event_source_unref(m->event_retry);
        ratelimit_reset(&m->ratelimit);

        assert_se(server_name_new(m, &runtime, SERVER_SYSTEM, "retry.example.org") == 0);
        m->current_server_name = &current;
        m->poll_interval_usec = 32 * USEC_PER_SEC;
        m->poll_interval_max_usec = 64 * USEC_PER_SEC;
        assert_se(manager_connect(m) == 0);
        assert_se(m->event_retry);
        assert_se(m->exhausted_servers);
        assert_se(m->poll_interval_usec == 64 * USEC_PER_SEC);

        m->ratelimit = RATELIMIT_OFF;
        assert_se(manager_retry_connect(m->event_retry, 0, m) == 1);
        assert_se(m->current_server_name == runtime);
}

TEST(manager_network_event_paths) {
        _cleanup_(manager_freep) Manager *m = NULL;
        _cleanup_(sd_event_source_unrefp) sd_event_source *timer = NULL;
        char name_string[] = "unusable.example.org";
        ServerName name = { .type = SERVER_SYSTEM, .string = name_string };
        ServerAddress address = { .name = &name };

        assert_se(manager_new(&m) == 0);
        m->network_monitor = NULL;
        test_network_ntp_error = -ENODATA;
        test_network_online = false;
        assert_se(sd_event_add_time_relative(m->event, &timer, CLOCK_BOOTTIME, USEC_PER_SEC, 0, test_time_handler, NULL) == 0);
        m->event_timer = sd_event_source_ref(timer);
        assert_se(manager_network_event_handler(NULL, -1, 0, m) == 0);
        assert_se(!manager_is_connected(m));

        test_network_online = true;
        assert_se(manager_network_event_handler(NULL, -1, 0, m) == 0);
        assert_se(!manager_is_connected(m));

        test_network_ntp_error = 0;
        test_network_ntp_servers = strv_new("online.example.org");
        assert_se(test_network_ntp_servers);
        assert_se(manager_network_event_handler(NULL, -1, 0, m) == 0);
        assert_se(m->current_server_name);
        assert_se(manager_is_connected(m));
        manager_disconnect(m);

        manager_flush_server_names(m, SERVER_LINK);
        strv_free(test_network_ntp_servers);
        test_network_ntp_servers = strv_new("online.example.org");
        assert_se(test_network_ntp_servers);
        name.manager = m;
        address.sockaddr.sa.sa_family = AF_UNSPEC;
        address.socklen = sizeof(struct sockaddr);
        m->current_server_name = &name;
        m->current_server_address = &address;
        assert_se(manager_network_event_handler(NULL, -1, 0, m) == 0);
        assert_se(!m->current_server_address || m->current_server_address == &address);

        test_network_ntp_error = -ENODATA;
        test_network_online = false;
        strv_free(test_network_ntp_servers);
        test_network_ntp_servers = NULL;
}

TEST(manager_timers_and_clock_watch) {
        _cleanup_(manager_freep) Manager *m = NULL;

        assert_se(manager_new(&m) == 0);
        assert_se(manager_begin(m) == -EHOSTUNREACH);

        assert_se(manager_arm_timer(m, 0) == 0);
        assert_se(!m->event_timer);
        assert_se(manager_arm_timer(m, USEC_PER_SEC) == 0);
        assert_se(m->event_timer);
        assert_se(manager_arm_timer(m, 2 * USEC_PER_SEC) == 0);
        assert_se(manager_arm_timer(m, 0) == 0);
        assert_se(!m->event_timer);

        assert_se(manager_clock_watch_setup(m) == 0);
        assert_se(m->event_clock_watch);
        m->jumped = true;
        assert_se(manager_clock_watch(m->event_clock_watch, -1, 0, m) == 0);
        assert_se(!m->jumped);

        char name_string[] = "clock-watch.example.org";
        ServerName name = { .manager = m, .type = SERVER_SYSTEM, .string = name_string };
        ServerAddress address = { .name = &name };
        address.sockaddr.sa.sa_family = AF_UNSPEC;
        address.socklen = sizeof(struct sockaddr);
        m->current_server_name = &name;
        m->current_server_address = &address;
        m->jumped = false;
        assert_se(manager_clock_watch(m->event_clock_watch, -1, 0, m) == 0);
}

TEST(manager_save_time) {
        _cleanup_(manager_freep) Manager *m = NULL;

        assert_se(manager_new(&m) == 0);
        test_touch_file_calls = 0;
        test_touch_file_error = -EIO;
        m->save_time_interval_usec = USEC_INFINITY;

        assert_se(manager_save_time_and_rearm(m, 1234) == 0);
        assert_se(test_touch_file_calls == 1);
        assert_se(test_touch_file_stamp == 1234);
        assert_se(m->save_on_exit);
        assert_se(manager_setup_save_time_event(m) == 0);
        assert_se(!m->event_save_time);
        assert_se(manager_free(NULL) == NULL);

        test_touch_file_error = 0;
        m->save_time_interval_usec = USEC_PER_SEC;
        assert_se(manager_setup_save_time_event(m) == 0);
        assert_se(m->event_save_time);
        assert_se(manager_save_time_and_rearm(m, 5678) == 0);
        assert_se(test_touch_file_stamp == 5678);
        assert_se(manager_save_time_handler(m->event_save_time, 0, m) == 0);
        assert_se(test_touch_file_calls == 3);
        assert_se(test_touch_file_stamp == USEC_INFINITY);
}

TEST(server_event_failure_is_nonfatal) {
        _cleanup_(manager_freep) Manager *m = NULL;
        ServerName *n;

        assert_se(manager_new(&m) == 0);
        test_fail_server_event = true;

        assert_se(server_name_new(m, &n, SERVER_SYSTEM, "event-failure.example.org") == 0);
        assert_se(m->system_servers == n);
        assert_se(server_name_free(n) == NULL);
        assert_se(!m->system_servers);

        test_fail_server_event = false;
}

TEST(manager_time_adjustment) {
        _cleanup_(manager_freep) Manager *m = NULL;

        assert_se(manager_new(&m) == 0);
        m->poll_interval_usec = 64 * USEC_PER_SEC;
        m->rtc_local_time = true;
        test_clock_adjtime_calls = 0;
        test_clock_adjtime_fail = false;

        assert_se(manager_adjust_clock(m, 0.25, 1) == 0);
        assert_se(test_clock_adjtime_calls == 1);
        assert_se(test_clock_adjtime_last.modes & ADJ_OFFSET);
        assert_se(!(test_clock_adjtime_last.modes & ADJ_SETOFFSET));
        assert_se(test_clock_adjtime_last.offset == 250 * NSEC_PER_MSEC);
        assert_se(test_clock_adjtime_last.status & STA_PLL);
        assert_se(test_clock_adjtime_last.status & STA_UNSYNC);
        assert_se(test_clock_adjtime_last.status & STA_INS);
        assert_se(m->drift_freq == 1234);

        m->rtc_local_time = false;
        m->jumped = false;
        assert_se(manager_adjust_clock(m, -0.5, -1) == 0);
        assert_se(test_clock_adjtime_calls == 2);
        assert_se(test_clock_adjtime_last.modes & ADJ_SETOFFSET);
        assert_se(test_clock_adjtime_last.time.tv_sec == -1);
        assert_se(test_clock_adjtime_last.time.tv_usec == 500 * NSEC_PER_MSEC);
        assert_se(test_clock_adjtime_last.status & STA_DEL);
        assert_se(!(test_clock_adjtime_last.status & STA_UNSYNC));
        assert_se(m->jumped);

        test_clock_adjtime_fail = true;
        m->drift_freq = 987;
        assert_se(manager_adjust_clock(m, 0, 0) == -EPERM);
        assert_se(m->drift_freq == 987);
        test_clock_adjtime_fail = false;
}

TEST(manager_spike_and_poll_adjustment) {
        _cleanup_(manager_freep) Manager *m = NULL;

        assert_se(manager_new(&m) == 0);

        assert_se(!manager_sample_spike_detection(m, 0, 0)); /* first sample is accepted */
        assert_se(m->packet_count == 1);

        m->poll_resync = true;
        assert_se(!manager_sample_spike_detection(m, 0.1, 0.2));
        assert_se(m->poll_resync);

        m->poll_resync = false;
        m->packet_count = 2;
        m->samples_idx = 0;
        m->samples[0] = (typeof(m->samples[0])) { .offset = 0.0, .delay = 0.5 };
        assert_se(!manager_sample_spike_detection(m, 1.0, 0.1)); /* offset exceeds delay */

        m->packet_count = 2;
        m->samples_idx = 0;
        m->samples_jitter = 0;
        m->samples[0] = (typeof(m->samples[0])) { .offset = 0.0, .delay = 0.5 };
        for (unsigned i = 1; i < ELEMENTSOF(m->samples); i++)
                m->samples[i] = (typeof(m->samples[0])) {};
        assert_se(!manager_sample_spike_detection(m, 0.1, 0.5)); /* not enough samples */

        m->packet_count = 3;
        m->samples_idx = 0;
        m->samples_jitter = 0;
        m->samples[0] = (typeof(m->samples[0])) { .offset = 0.0, .delay = 0.01 };
        for (unsigned i = 1; i < ELEMENTSOF(m->samples); i++)
                m->samples[i] = (typeof(m->samples[0])) {};
        assert_se(manager_sample_spike_detection(m, 0.2, 1.0)); /* worse than best sample */

        m->packet_count = 3;
        m->samples_idx = 0;
        m->samples_jitter = 0;
        m->samples[0] = (typeof(m->samples[0])) { .offset = 0.0, .delay = 1.0 };
        for (unsigned i = 1; i < ELEMENTSOF(m->samples); i++)
                m->samples[i] = (typeof(m->samples[0])) {};
        assert_se(manager_sample_spike_detection(m, 0.2, 1.0)); /* changed offset vs old jitter */

        m->packet_count = 3;
        m->samples_idx = 0;
        m->samples_jitter = 1;
        m->samples[0] = (typeof(m->samples[0])) { .offset = 0.0, .delay = 1.0 };
        for (unsigned i = 1; i < ELEMENTSOF(m->samples); i++)
                m->samples[i] = (typeof(m->samples[0])) {};
        assert_se(!manager_sample_spike_detection(m, 0.2, 1.0));

        m->poll_interval_min_usec = 32 * USEC_PER_SEC;
        m->poll_interval_max_usec = 128 * USEC_PER_SEC;
        m->poll_interval_usec = 32 * USEC_PER_SEC;
        m->poll_resync = true;
        manager_adjust_poll(m, 0, false);
        assert_se(m->poll_interval_usec == m->poll_interval_min_usec && !m->poll_resync);

        manager_adjust_poll(m, 0.5, false);
        assert_se(m->poll_interval_usec == m->poll_interval_min_usec);

        m->poll_interval_usec = 32 * USEC_PER_SEC;
        manager_adjust_poll(m, 0, false);
        assert_se(m->poll_interval_usec == 64 * USEC_PER_SEC);
        m->poll_interval_usec = m->poll_interval_max_usec;
        manager_adjust_poll(m, 0, false);
        assert_se(m->poll_interval_usec == m->poll_interval_max_usec);

        m->poll_interval_usec = 64 * USEC_PER_SEC;
        manager_adjust_poll(m, 0.2, true);
        assert_se(m->poll_interval_usec == 32 * USEC_PER_SEC);
        m->poll_interval_usec = m->poll_interval_min_usec;
        manager_adjust_poll(m, 0.2, true);
        assert_se(m->poll_interval_usec == m->poll_interval_min_usec);

        m->poll_interval_usec = 64 * USEC_PER_SEC;
        manager_adjust_poll(m, 0.1, false); /* inside both thresholds */
        assert_se(m->poll_interval_usec == 64 * USEC_PER_SEC);
}

TEST(manager_receive_validation_paths) {
        _cleanup_(manager_freep) Manager *m = NULL;
        _cleanup_close_ int server_fd = -EBADF;
        _cleanup_close_ int pipe_read = -EBADF, pipe_write = -EBADF;
        struct sockaddr_in client_address = {};
        socklen_t client_address_len;
        union sockaddr_union server_address = {};
        socklen_t server_address_len = sizeof(server_address.in);
        struct ntp_msg request, response = {
                .field = NTP_FIELD(0, 4, NTP_MODE_SERVER),
                .stratum = 2,
                .precision = -20,
        };
        uint8_t oversized[sizeof(struct ntp_msg) + 1] = {};
        char name_string[] = "validation-test";
        ServerName name;
        ServerAddress address;
        int disabled = 0;

        server_fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        assert_se(server_fd >= 0);
        server_address.in.sin_family = AF_INET;
        server_address.in.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        assert_se(bind(server_fd, &server_address.sa, server_address_len) == 0);
        assert_se(getsockname(server_fd, &server_address.sa, &server_address_len) == 0);

        int pipe_fds[2];
        assert_se(pipe2(pipe_fds, O_CLOEXEC | O_NONBLOCK) == 0);
        pipe_read = pipe_fds[0];
        pipe_write = pipe_fds[1];
        assert_se(manager_new(&m) == 0);
        name = (ServerName) { .manager = m, .type = SERVER_SYSTEM, .string = name_string };
        address = (ServerAddress) {
                .name = &name,
                .sockaddr = server_address,
                .socklen = server_address_len,
        };
        m->current_server_name = &name;
        m->current_server_address = &address;

        /* A readable socket with no packet is harmless. */
        assert_se(test_ntp_start_exchange(m, server_fd, &request, &client_address, &client_address_len) == sizeof(request));
        assert_se(manager_receive_response(m->event_receive, m->server_socket, EPOLLIN, m) == 0);

        /* Socket errors and malformed packet lengths disconnect cleanly. */
        assert_se(manager_receive_response(m->event_receive, m->server_socket, EPOLLERR, m) == 0);
        test_ntp_prepare_manager(m, &name, &address);
        assert_se(test_ntp_start_exchange(m, server_fd, &request, &client_address, &client_address_len) == sizeof(request));
        assert_se(write(pipe_write, "x", 1) == 1);
        assert_se(manager_receive_response(m->event_receive, pipe_read, EPOLLIN, m) == 0);
        assert_se(read(pipe_read, oversized, 1) == 1);

        test_ntp_prepare_manager(m, &name, &address);
        assert_se(test_ntp_start_exchange(m, server_fd, &request, &client_address, &client_address_len) == sizeof(request));
        memcpy(oversized, &response, sizeof(response));
        oversized[sizeof(response)] = 1;
        assert_se(sendto(server_fd, oversized, sizeof(oversized), 0, (struct sockaddr*) &client_address, client_address_len) == sizeof(oversized));
        assert_se(manager_receive_response(m->event_receive, m->server_socket, EPOLLIN, m) == 0);

        /* Replies from another endpoint are ignored. */
        test_ntp_prepare_manager(m, &name, &address);
        assert_se(test_ntp_start_exchange(m, server_fd, &request, &client_address, &client_address_len) == sizeof(request));
        m->current_server_address = NULL;
        assert_se(sendto(server_fd, &response, sizeof(response), 0, (struct sockaddr*) &client_address, client_address_len) == sizeof(response));
        assert_se(manager_receive_response(m->event_receive, m->server_socket, EPOLLIN, m) == 0);

        /* Exercise missing timestamps and replies that arrived before a request. */
        test_ntp_prepare_manager(m, &name, &address);
        assert_se(test_ntp_start_exchange(m, server_fd, &request, &client_address, &client_address_len) == sizeof(request));
        assert_se(setsockopt(m->server_socket, SOL_SOCKET, SO_TIMESTAMPNS, &disabled, sizeof(disabled)) == 0);
        response.origin_time = request.trans_time;
        assert_se(sendto(server_fd, &response, sizeof(response), 0, (struct sockaddr*) &client_address, client_address_len) == sizeof(response));
        assert_se(manager_receive_response(m->event_receive, m->server_socket, EPOLLIN, m) == -EINVAL);

        test_ntp_prepare_manager(m, &name, &address);
        assert_se(test_ntp_start_exchange(m, server_fd, &request, &client_address, &client_address_len) == sizeof(request));
        m->pending = false;
        assert_se(setsockopt(m->server_socket, SOL_SOCKET, SO_TIMESTAMPNS, &(int) { 1 }, sizeof(int)) == 0);
        response.origin_time = request.trans_time;
        assert_se(sendto(server_fd, &response, sizeof(response), 0, (struct sockaddr*) &client_address, client_address_len) == sizeof(response));
        assert_se(manager_receive_response(m->event_receive, m->server_socket, EPOLLIN, m) == 0);

        /* A valid cookie is required before validating server timestamps and flags. */
        test_ntp_prepare_manager(m, &name, &address);
        assert_se(test_ntp_start_exchange(m, server_fd, &request, &client_address, &client_address_len) == sizeof(request));
        response.origin_time = request.trans_time;
        response.origin_time.frac ^= htobe32(1);
        assert_se(sendto(server_fd, &response, sizeof(response), 0, (struct sockaddr*) &client_address, client_address_len) == sizeof(response));
        assert_se(manager_receive_response(m->event_receive, m->server_socket, EPOLLIN, m) == 0);

#define START_RESPONSE() do { \
                test_ntp_prepare_manager(m, &name, &address); \
                assert_se(test_ntp_start_exchange(m, server_fd, &request, &client_address, &client_address_len) == sizeof(request)); \
                response.origin_time = request.trans_time; \
                response.recv_time.sec = request.trans_time.sec; \
                response.trans_time.sec = request.trans_time.sec; \
                response.stratum = 2; \
                response.field = NTP_FIELD(0, 4, NTP_MODE_SERVER); \
                response.root_delay.sec = 0; \
        } while (0)
#define SEND_RESPONSE() do { \
                assert_se(sendto(server_fd, &response, sizeof(response), 0, (struct sockaddr*) &client_address, client_address_len) == sizeof(response)); \
                assert_se(manager_receive_response(m->event_receive, m->server_socket, EPOLLIN, m) == 0); \
        } while (0)

        START_RESPONSE();
        response.recv_time.sec = 0;
        response.trans_time.sec = 0;
        SEND_RESPONSE();

        START_RESPONSE();
        response.stratum = 0;
        SEND_RESPONSE();

        START_RESPONSE();
        response.stratum = 2;
        response.field = NTP_FIELD(0, 2, NTP_MODE_SERVER);
        SEND_RESPONSE();

        START_RESPONSE();
        response.field = NTP_FIELD(0, 4, NTP_MODE_CLIENT);
        SEND_RESPONSE();

        START_RESPONSE();
        response.field = NTP_FIELD(0, 4, NTP_MODE_SERVER);
        response.root_delay.sec = htobe16(UINT16_MAX);
        SEND_RESPONSE();

        /* Leap second announcements are accepted on otherwise valid replies. */
        START_RESPONSE();
        response.root_delay.sec = 0;
        response.field = NTP_FIELD(NTP_LEAP_PLUSSEC, 4, NTP_MODE_SERVER);
        m->packet_count = 3;
        m->samples[0].delay = 0.01;
        SEND_RESPONSE();

        START_RESPONSE();
        response.field = NTP_FIELD(NTP_LEAP_MINUSSEC, 4, NTP_MODE_SERVER);
        m->packet_count = 3;
        m->samples[0].delay = 0.01;
        SEND_RESPONSE();

#undef SEND_RESPONSE
#undef START_RESPONSE
}

TEST(manager_ntp_request_response) {
        _cleanup_(manager_freep) Manager *m = NULL;
        _cleanup_close_ int server_fd = -EBADF;
        struct sockaddr_in client_address = {};
        socklen_t client_address_len = sizeof(client_address);
        union sockaddr_union server_address = {};
        socklen_t server_address_len = sizeof(server_address.in);
        struct timeval timeout = { .tv_sec = 2 };
        struct ntp_msg request, response = {
                .field = NTP_FIELD(0, 4, NTP_MODE_SERVER),
                .stratum = 2,
                .precision = -20,
        };
        char server_name_string[] = "loopback-test";
        ssize_t n;
        ServerName server_name;
        ServerAddress address;

        server_fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        assert_se(server_fd >= 0);
        assert_se(setsockopt(server_fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0);

        server_address.in.sin_family = AF_INET;
        server_address.in.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        assert_se(bind(server_fd, &server_address.sa, server_address_len) == 0);
        assert_se(getsockname(server_fd, &server_address.sa, &server_address_len) == 0);

        assert_se(manager_new(&m) == 0);
        server_name = (ServerName) { .manager = m, .type = SERVER_SYSTEM, .string = server_name_string };
        address = (ServerAddress) {
                .name = &server_name,
                .sockaddr = server_address,
                .socklen = server_address_len,
        };
        m->current_server_name = &server_name;
        m->current_server_address = &address;
        m->packet_count = 3;
        m->samples[0].delay = 0.01;

        assert_se(manager_begin(m) == 0);
        assert_se(m->pending);

        n = recvfrom(server_fd, &request, sizeof(request), 0,
                     (struct sockaddr*) &client_address, &client_address_len);
        assert_se(n == sizeof(request));
        assert_se(NTP_FIELD_MODE(request.field) == NTP_MODE_CLIENT);

        response.origin_time = request.trans_time;
        response.origin_time.frac ^= htobe32(1);
        assert_se(sendto(server_fd, &response, sizeof(response), 0,
                         (struct sockaddr*) &client_address, client_address_len) == sizeof(response));
        assert_se(manager_receive_response(m->event_receive, m->server_socket, EPOLLIN, m) == 0);
        assert_se(m->pending); /* a reply with a wrong transmit cookie is ignored */

        response.origin_time = request.trans_time;
        response.recv_time.sec = request.trans_time.sec;
        response.trans_time.sec = htobe32(be32toh(request.trans_time.sec) - 2);
        assert_se(sendto(server_fd, &response, sizeof(response), 0,
                         (struct sockaddr*) &client_address, client_address_len) == sizeof(response));
        assert_se(manager_receive_response(m->event_receive, m->server_socket, EPOLLIN, m) == 0);
        assert_se(!m->pending);
        assert_se(m->packet_count == 4);
        assert_se(m->spike); /* this fixture avoids making a real clock adjustment */
        assert_se(m->talking);
        assert_se(m->ntpmsg.stratum == 2);
        assert_se(!m->event_timeout);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
