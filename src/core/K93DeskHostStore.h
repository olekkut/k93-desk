#ifndef K93_DESK_HOST_STORE_H
#define K93_DESK_HOST_STORE_H

/*
 * K93DeskHostStore.h
 * K93Desk v1.3.0 - Pure-C99 JSON-Backed Host Profiles & Global Settings Store
 *
 * Backed by K93JSON (yyjson) and crash-safe k93_atomic_write_file (0600 mode),
 * with transparent secret-reference scrubbing and migration hooks so saved
 * passwords/tokens live in K93SecretStore rather than plaintext JSON on disk.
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
#define K93_DESK_STORE_SCHEMA_VERSION 2u
#define K93_DESK_SECRET_REF_PREFIX "k93sec:"

typedef struct K93DeskHostStore {
    K93DeskHostProfile    hosts[K93_DESK_MAX_HOSTS];
    size_t                host_count;
    K93DeskGlobalSettings settings;
    uint32_t              next_id_seq;
    /* Per-host secret ref preserved across saves when load_secret fails transiently (rc < 0),
     * ensuring a temporary Keychain/vault lock never wipes stored credentials. */
    char                  preserved_secret_ids[K93_DESK_MAX_HOSTS][K93_DESK_HOST_ID_MAX];
} K93DeskHostStore;

/* Initialize store with 0 hosts and default iPad 2 global settings. */
void k93_desk_host_store_init(K93DeskHostStore *store);

/* Clear all saved hosts while preserving or resetting defaults. */
void k93_desk_host_store_clear(K93DeskHostStore *store);

/* Populate sample quick-start preset profiles if store is currently empty. */
int  k93_desk_host_store_seed_defaults(K93DeskHostStore *store);

/* Return true if profile matches one of the built-in uncustomized seeded demo hosts. */
bool k93_desk_host_profile_is_demo(const K93DeskHostProfile *profile);

/*
 * Remove all built-in seeded demo hosts from store while preserving all user-added
 * or user-customized host profiles. Returns the number of demo hosts removed.
 */
size_t k93_desk_host_store_clear_demo_hosts(K93DeskHostStore *store);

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

/*
 * Lookup an existing saved host matching (protocol, address, port) case-insensitively
 * on address (useful for deduplicating Bonjour-discovered LAN hosts).
 * Writes matched host id into out_id if non-NULL. Returns 0 if found, -1 if not found.
 */
int  k93_desk_host_store_find_by_endpoint(const K93DeskHostStore *store,
                                          K93DeskProtocolKind protocol,
                                          const char *address,
                                          uint16_t port,
                                          char *out_id,
                                          size_t out_id_cap);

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

/* =========================================================================
 * Secret-Reference Helpers & Pluggable Encrypted Secret Store Callbacks
 * ========================================================================= */

/* Return true if cred is a valid "k93sec:<secret_id>" reference token. */
bool k93_desk_credential_is_secret_ref(const char *cred);

/* Format secret_id into "k93sec:<secret_id>". Returns 0 on success, -1 on error. */
int  k93_desk_secret_ref_format(const char *secret_id, char *out_ref, size_t out_cap);

/* Extract <secret_id> from a "k93sec:<secret_id>" token. Returns 0 on success, -1 on error. */
int  k93_desk_secret_ref_extract_id(const char *cred, char *out_id, size_t out_cap);

typedef struct K93DeskSecretCallbacks {
    void *ctx;
    /* Persist plaintext secret for secret_id. Return 0 on success, -1 on error. */
    int (*store_secret)(void *ctx, const char *secret_id, const char *secret);
    /* Fetch plaintext secret for secret_id into out_secret.
     * Return 0 if found, 1 if not found, -1 on error. */
    int (*load_secret)(void *ctx, const char *secret_id, char *out_secret, size_t out_cap);
    /* Optional delete callback (may be NULL). Return 0 on success or not-found. */
    int (*delete_secret)(void *ctx, const char *secret_id);
} K93DeskSecretCallbacks;

/*
 * Serialize entire store (hosts + global settings) to heap-allocated UTF-8 JSON.
 * Hosts whose credential_key is a "k93sec:<id>" reference serialize with
 * "credential_key": "" and "credential_secret_id": "<id>" so zero plaintext
 * credentials appear in JSON output.
 * Caller must free() the returned string. Returns NULL on error.
 */
char *k93_desk_host_store_to_json(const K93DeskHostStore *store, size_t *out_len);

/*
 * Parse JSON into store (replaces existing contents on success; leaves store
 * untouched if JSON is malformed). Compatible with schema v1 and v2 JSON files.
 * Returns 0 on success, -1 on error.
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
 * Persist store atomically to disk while storing non-empty credentials via cb
 * and scrubbing plaintext credentials from the on-disk JSON (writing
 * credential_key="" + credential_secret_id="<host_id>").
 * Leaves the caller's in-memory store hydrated and untouched.
 * If cb == NULL, behaves identically to k93_desk_host_store_save_file().
 * Returns 0 on success, -1 on failure (never silently writes plaintext when cb is set).
 */
int  k93_desk_host_store_save_file_with_secrets(const K93DeskHostStore *store,
                                                const char *path,
                                                const K93DeskSecretCallbacks *cb);

/*
 * Load store from disk JSON file.
 * Returns:
 *   0 : file existed and loaded cleanly
 *   1 : file did not exist (store initialized to clean defaults)
 *  -1 : I/O error, oversized file (> 2 MiB), or malformed JSON
 */
int  k93_desk_host_store_load_file(K93DeskHostStore *store, const char *path);

/*
 * Load store from disk JSON file, hydrating "k93sec:<id>" references from cb
 * into memory and transparently migrating any legacy plaintext credentials into
 * cb (immediately re-saving scrubbed JSON to disk if any host migrated).
 * Never drops or corrupts existing user hosts even if secret migration fails.
 * If out_migrated_count != NULL, writes number of hosts migrated from plaintext.
 * Return codes match k93_desk_host_store_load_file() (0=loaded, 1=missing, -1=error).
 */
int  k93_desk_host_store_load_file_with_secrets(K93DeskHostStore *store,
                                                const char *path,
                                                const K93DeskSecretCallbacks *cb,
                                                size_t *out_migrated_count);

#ifdef __cplusplus
}
#endif

#endif /* K93_DESK_HOST_STORE_H */
