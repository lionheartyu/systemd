/* SPDX-License-Identifier: LGPL-2.1-or-later */

/* Some unit tests for the helper functions in timesyncd. */

#include <errno.h>

#include "log.h"
#include "macro.h"
#include "time-util.h"
#include "timesyncd-conf.h"
#include "tests.h"

static void assert_server_names(ServerName *head, char **expected) {
        size_t i = 0;

        LIST_FOREACH(names, n, head) {
                assert_se(expected[i]);
                assert_se(streq(n->string, expected[i]));
                i++;
        }

        assert_se(!expected[i]);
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

DEFINE_TEST_MAIN(LOG_DEBUG);
