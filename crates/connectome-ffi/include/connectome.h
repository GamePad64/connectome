/* connectome C ABI (v1) — hand-written (cbindgen post-v1).
 * Polling event model; every call catches panics; errors via
 * ctm_last_error() (thread-local, NUL-terminated). */
#ifndef CONNECTOME_H
#define CONNECTOME_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct NodeHandle NodeHandle;
typedef struct PollSlot PollSlot;

/* Create a Node from JSON config:
 *   {"profile_dir": "...", "profile": "name"}
 * Missing profile file → created. NULL on error. */
NodeHandle *ctm_node_new(const char *config_json);
void ctm_node_free(NodeHandle *handle);

/* Publish payload to topic. Returns 0 ok, -1 error. */
int32_t ctm_node_publish(NodeHandle *handle, const char *topic,
                         const uint8_t *payload, size_t payload_len);

/* Poll the next event; NULL when none pending. */
PollSlot *ctm_node_poll(NodeHandle *handle);
/* Event kinds: 1 PeerUp, 2 PeerDown, 3 TopicEvent, 4 RelayLoad, 0 none. */
int32_t ctm_event_kind(const PollSlot *slot);
/* TopicEvent payload (owned; free with ctm_free_buf). NULL for other kinds. */
uint8_t *ctm_event_payload(const PollSlot *slot, size_t *out_len);
void ctm_event_free(PollSlot *slot);
void ctm_free_buf(uint8_t *ptr, size_t len);

/* Last error on this thread (empty when none). Valid until next call. */
const char *ctm_last_error(void);

#ifdef __cplusplus
}
#endif

#endif /* CONNECTOME_H */
