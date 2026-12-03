/* Smoke test for melee_handoff.h (C99 with -Dbool=int + C++17). */
#define _CRT_SECURE_NO_WARNINGS
#include "melee_handoff.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    const char* tmp = getenv("TMPDIR");
#ifdef _WIN32
    if (tmp == NULL) {
        tmp = getenv("TEMP");
    }
#endif
    if (tmp == NULL) {
        tmp = "/tmp";
    }
    char dir[512];
    snprintf(dir, sizeof dir, "%s/melee-handoff-c-smoke", tmp);

    const char* caps[4] = {"focus", "quit", "load_replay", "replay_takeover"};
    MeleeHandoffHost* host = melee_handoff_host_create("c-smoke-host", "1.0.0", caps, 4, dir);
    assert(host != NULL);
    assert(melee_handoff_host_controller_count(host) == 0);

    const char* env = melee_handoff_host_handoff_env(host);
    assert(env != NULL && env[0] != '\0');

    MeleeHandoffCommand cmd;
    memset(&cmd, 0, sizeof cmd);
    assert(melee_handoff_host_poll(host, &cmd) == 0);

    /* Non-loopback connect_env MUST fail closed (return NULL). */
    MeleeHandoffHost* bad = melee_handoff_host_connect_env(
        "c-smoke-host",
        "1.0.0",
        caps,
        4,
        "tcp://192.168.1.50:9000#0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    assert(bad == NULL);

    /* Invalid args on ack/poll/emit_event fail cleanly without crashing. */
    assert(melee_handoff_host_poll(NULL, &cmd) == -1);
    assert(melee_handoff_host_ack(host, 1, NULL, MELEE_HANDOFF_ACK_OK, "ok", NULL) == -1);
    assert(melee_handoff_host_ack(host, 1, "cmd-1", MELEE_HANDOFF_ACK_OK, "ok", "rt_smoke") == 0);
    assert(melee_handoff_host_emit_event(NULL, "restarting", NULL) == -1);
    assert(melee_handoff_host_emit_event(host, NULL, NULL) == -1);
    assert(melee_handoff_host_emit_event(host, "bad kind", "{}") == -1);
    assert(melee_handoff_host_emit_event(host, "restarting", "{invalid") == -1);
    assert(melee_handoff_host_emit_event(host, "restarting", NULL) == 0);
    assert(melee_handoff_host_emit_event(host, "restarting", "") == 0);
    assert(melee_handoff_host_emit_event(host, "restarting", "{\"resume_token\":\"rt_smoke\"}") == 0);

    melee_handoff_host_destroy(host);

    printf("melee_handoff C99 smoke OK\n");
    return 0;
}
