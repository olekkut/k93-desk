#import <Foundation/Foundation.h>
#include "core/K93DeskHostStore.h"

@class K93SecretStore;

NS_ASSUME_NONNULL_BEGIN

FOUNDATION_EXPORT NSString * const K93DeskHostSecretsServiceName;

/*
 * K93DeskHostSecrets
 * Objective-C ARC bridge connecting pure-C99 K93DeskHostStore to
 * K93ApplianceKit v2.0.0's K93SecretStore (iOS Keychain primary with automatic
 * AES-256-GCM 0600 encrypted file fallback).
 *
 * Guarantees:
 *   - K93DeskHostStore.c stays 100% pure C99 with zero Apple/ObjC headers.
 *   - Legacy plaintext credentials in k93desk_hosts.json migrate transparently
 *     into K93SecretStore on load without losing any existing user hosts.
 *   - Saved k93desk_hosts.json files contain zero plaintext passwords (writing
 *     credential_key="" and credential_secret_id="<host_id>").
 *   - Custom/temp store paths (e.g. --self-test) use an isolated encrypted vault
 *     next to the temp JSON file so real user Keychain credentials are never touched.
 */
@interface K93DeskHostSecrets : NSObject

@property (nonatomic, strong, readonly) K93SecretStore *secretStore;
@property (nonatomic, copy, readonly) NSString *serviceName;

/* Shared production bridge scoped to K93DeskHostSecretsServiceName. */
+ (instancetype)sharedSecrets;

/* Isolated encrypted-file bridge anchored beside a custom/test store JSON path. */
+ (instancetype)isolatedSecretsForStorePath:(NSString *)storePath;

- (instancetype)initWithSecretStore:(nullable K93SecretStore *)secretStore
                        serviceName:(nullable NSString *)serviceName NS_DESIGNATED_INITIALIZER;

- (instancetype)init;

/*
 * Load host store from JSON path, hydrating secret references from K93SecretStore
 * and transparently migrating any legacy plaintext credentials out of JSON.
 * Returns 0 on loaded, 1 if file does not exist (store initialized clean), -1 on error.
 */
- (int)loadStore:(K93DeskHostStore *)store
        fromPath:(NSString *)path
   migratedCount:(nullable size_t *)outMigratedCount;

/*
 * Persist host store atomically to JSON path while writing non-empty credentials
 * into K93SecretStore and scrubbing plaintext passwords from the JSON file.
 */
- (BOOL)saveStore:(const K93DeskHostStore *)store
           toPath:(NSString *)path;

/* Remove a deleted or cleared host's secret from K93SecretStore. */
- (BOOL)deleteSecretForHostId:(NSString *)hostId;

/* Direct secret store/lookup helpers for verification and diagnostics. */
- (BOOL)storeSecret:(NSString *)secret
          forHostId:(NSString *)hostId
              error:(NSError * _Nullable * _Nullable)error;
- (nullable NSString *)secretForHostId:(NSString *)hostId
                                 error:(NSError * _Nullable * _Nullable)error;

@end

NS_ASSUME_NONNULL_END
