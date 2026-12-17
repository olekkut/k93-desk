#ifndef K93_DESK_HOST_STORE_H
#define K93_DESK_HOST_STORE_H

/*
 * K93DeskHostStore.h
 * K93Desk v1.1.0 - Pure-C99 JSON-Backed Host Profiles & Global Settings Store
 *
 * Backed by K93JSON (yyjson) and crash-safe k93_atomic_write_file (0600 mode).
 * Zero ObjC/UIKit dependencies; compiles cleanly under host clang & gcc -std=c99.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "core/K93DeskProtocol.h"

#ifdef __cplusplus
extern "C" {
#endif

#define K93_DESK_MAX_HOSTS 64u
#define K93_DESK_STORE_SCHEMA_VERSION 1u

typedef struct K93DeskHostStore {
    K93DeskHostProfile    hosts[K93_DESK_MAX_HOSTS];
    size_t                host_count;
    K93DeskGlobalSettings settings;
    uint32_t              next_id_seq;
} K93DeskHostStore;

/* Initialize store with 0 hosts and default iPad 2 global settings. */
void k93_desk_host_store_init(K93DeskHostStore *store);

/* Clear all saved hosts while preserving or resetting defaults. */
void k93_desk_host_store_clear(K93DeskHostStore *store);

/* Populate sample quick-start preset profiles if store is currently empty. */
int  k93_desk_host_store_seed_defaults(K93DeskHostStore *store);

/*
 * Sanitize a user-entered host endpoint or URI into a clean host/IP token.
 * Strips leading/trailing ASCII whitespace, known URI schemes case-insensitively
 * (vnc://, rdp://, moonlight://, rustdesk://, k93beam://, http://, https://),
 * optional userinfo@ prefix, and trailing /path, ?query, or #fragment.
 * Supports IPv6 [addr]:port and host:port: if an explicit valid port (1..65535)
 * is present and out_port != NULL, writes it to *out_port; if no explicit port
 * is present, leaves *out_port unchanged. Rejects malformed/out-of-range ports.
 * Safe for in-place use (raw_input == out_host).
 * Returns 0 on valid non-empty sanitized host, -1 on invalid/empty input.
 */
int  k93_desk_sanitize_host_endpoint(const char *raw_input,
                                     char *out_host,
                                     size_t out_host_cap,
                                     uint16_t *out_port);

/* Sanitize & clamp numeric fields and guarantee NUL-termination of strings. */
void k93_desk_host_profile_clamp(K93DeskHostProfile *profile);
void k93_desk_global_settings_clamp(K93DeskGlobalSettings *settings);

/*
 * Validate host profile before saving or connecting.
 * Returns 0 on valid profile, -1 on error (writes ASCII reason into err_buf if non-NULL).
 */
int  k93_desk_host_profile_validate(const K93DeskHostProfile *profile,
                                    char *err_buf,
                                    size_t err_cap);

/*
 * Add a new host (generating a stable id if profile->id is empty) or update
 * an existing host matching profile->id.
 * Copies resulting id into out_id if non-NULL.
 * Returns 0 on success, -1 on validation failure or store capacity exceeded.
 */
int  k93_desk_host_store_upsert(K93DeskHostStore *store,
                                const K93DeskHostProfile *profile,
                                char *out_id,
                                size_t out_id_cap);

/* Remove host by exact id. Returns 0 if removed, -1 if not found. */
int  k93_desk_host_store_remove(K93DeskHostStore *store, const char *id);

/* Lookup host by id (returns pointer valid until next mutation, or NULL). */
const K93DeskHostProfile *k93_desk_host_store_find(const K93DeskHostStore *store,
                                                   const char *id);

/* Copy host at index [0 .. host_count-1]. Returns 0 on success, -1 if out of range. */
int  k93_desk_host_store_get(const K93DeskHostStore *store,
                             size_t index,
                             K93DeskHostProfile *out_profile);

/* Return number of saved hosts. */
size_t k93_desk_host_store_count(const K93DeskHostStore *store);

/* Update last_connected_ts on matching host id. Returns 0 on success, -1 if not found. */
int  k93_desk_host_store_mark_connected(K93DeskHostStore *store,
                                        const char *id,
                                        int64_t unix_ts);

/*
 * Serialize entire store (hosts + global settings) to heap-allocated UTF-8 JSON.
 * Caller must free() the returned string. Returns NULL on error.
 */
char *k93_desk_host_store_to_json(const K93DeskHostStore *store, size_t *out_len);

/*
 * Parse JSON into store (replaces existing contents on success; leaves store
 * untouched if JSON is malformed). Returns 0 on success, -1 on error.
 */
int  k93_desk_host_store_from_json(K93DeskHostStore *store,
                                   const char *json,
                                   size_t len);

/*
 * Persist store atomically to disk via k93_atomic_write_file (mode 0600).
 * Returns 0 on success, -1 on failure.
 */
int  k93_desk_host_store_save_file(const K93DeskHostStore *store, const char *path);

/*
 * Load store from disk JSON file.
 * Returns:
 *   0 : file existed and loaded cleanly
 *   1 : file did not exist (store initialized to clean defaults)
 *  -1 : I/O error, oversized file (> 2 MiB), or malformed JSON
 */
int  k93_desk_host_store_load_file(K93DeskHostStore *store, const char *path);

#ifdef __cplusplus
}
#endif

#endif /* K93_DESK_HOST_STORE_H */
