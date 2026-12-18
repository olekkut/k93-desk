#import "core/K93DeskHostSecrets.h"
#import "runtime/K93SecretStore.h"

#include <string.h>
#include <sys/stat.h>

NSString * const K93DeskHostSecretsServiceName = @"org.olekkut.k93desk.hosts";

static NSString *k93_desk_default_vault_path(void) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray<NSString *> *appSupport =
        NSSearchPathForDirectoriesInDomains(NSApplicationSupportDirectory, NSUserDomainMask, YES);
    NSString *baseDir = appSupport.firstObject ?: NSTemporaryDirectory();
    NSString *privDir = [baseDir stringByAppendingPathComponent:@"K93Desk"];
    NSDictionary *attrs = @{ NSFilePosixPermissions: @(0700) };
    if (![fm fileExistsAtPath:privDir]) {
        [fm createDirectoryAtPath:privDir withIntermediateDirectories:YES attributes:attrs error:nil];
    }
    (void)chmod(privDir.UTF8String, 0700);
    return [privDir stringByAppendingPathComponent:@"k93desk_secrets.vault"];
}

static int k93_desk_host_secrets_store_cb(void *ctx, const char *secret_id, const char *secret) {
    @autoreleasepool {
        if (!ctx || !secret_id || secret_id[0] == '\0' || !secret) {
            return -1;
        }
        K93DeskHostSecrets *bridge = (__bridge K93DeskHostSecrets *)ctx;
        NSString *acct = [NSString stringWithUTF8String:secret_id];
        NSString *val = [NSString stringWithUTF8String:secret];
        if (acct.length == 0 || val == nil) {
            return -1;
        }
        NSError *err = nil;
        return [bridge storeSecret:val forHostId:acct error:&err] ? 0 : -1;
    }
}

static int k93_desk_host_secrets_load_cb(void *ctx,
                                         const char *secret_id,
                                         char *out_secret,
                                         size_t out_cap) {
    @autoreleasepool {
        if (!ctx || !secret_id || secret_id[0] == '\0' || !out_secret || out_cap == 0u) {
            return -1;
        }
        out_secret[0] = '\0';
        K93DeskHostSecrets *bridge = (__bridge K93DeskHostSecrets *)ctx;
        NSString *acct = [NSString stringWithUTF8String:secret_id];
        if (acct.length == 0) {
            return -1;
        }
        NSError *err = nil;
        NSString *val = [bridge secretForHostId:acct error:&err];
        if (!val) {
            return (err != nil) ? -1 : 1;
        }
        const char *utf8 = val.UTF8String;
        if (!utf8) {
            return -1;
        }
        size_t len = strlen(utf8);
        if (len >= out_cap) {
            len = out_cap - 1u;
        }
        if (len > 0u) {
            memcpy(out_secret, utf8, len);
        }
        out_secret[len] = '\0';
        return 0;
    }
}

static int k93_desk_host_secrets_delete_cb(void *ctx, const char *secret_id) {
    @autoreleasepool {
        if (!ctx || !secret_id || secret_id[0] == '\0') {
            return -1;
        }
        K93DeskHostSecrets *bridge = (__bridge K93DeskHostSecrets *)ctx;
        NSString *acct = [NSString stringWithUTF8String:secret_id];
        if (acct.length == 0) {
            return -1;
        }
        return [bridge deleteSecretForHostId:acct] ? 0 : -1;
    }
}

@implementation K93DeskHostSecrets

+ (instancetype)sharedSecrets {
    static K93DeskHostSecrets *shared = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        K93SecretStore *store = [[K93SecretStore alloc] initWithService:K93DeskHostSecretsServiceName
                                                            backendMode:K93SecretStoreBackendAuto
                                                       fallbackFilePath:k93_desk_default_vault_path()];
        shared = [[K93DeskHostSecrets alloc] initWithSecretStore:store
                                                     serviceName:K93DeskHostSecretsServiceName];
    });
    return shared;
}

+ (instancetype)isolatedSecretsForStorePath:(NSString *)storePath {
    NSString *vaultPath = (storePath.length > 0)
        ? [storePath stringByAppendingString:@".vault"]
        : [NSTemporaryDirectory() stringByAppendingPathComponent:@"k93desk_isolated.vault"];
    K93SecretStore *store = [[K93SecretStore alloc] initWithService:K93DeskHostSecretsServiceName
                                                        backendMode:K93SecretStoreBackendEncryptedFileOnly
                                                   fallbackFilePath:vaultPath];
    return [[K93DeskHostSecrets alloc] initWithSecretStore:store
                                               serviceName:K93DeskHostSecretsServiceName];
}

- (instancetype)init {
    return [self initWithSecretStore:nil serviceName:K93DeskHostSecretsServiceName];
}

- (instancetype)initWithSecretStore:(nullable K93SecretStore *)secretStore
                        serviceName:(nullable NSString *)serviceName {
    self = [super init];
    if (self) {
        _serviceName = (serviceName.length > 0) ? [serviceName copy] : K93DeskHostSecretsServiceName;
        if (secretStore) {
            _secretStore = secretStore;
        } else {
            _secretStore = [[K93SecretStore alloc] initWithService:_serviceName
                                                       backendMode:K93SecretStoreBackendAuto
                                                  fallbackFilePath:k93_desk_default_vault_path()];
        }
    }
    return self;
}

- (K93DeskSecretCallbacks)makeCallbacks {
    K93DeskSecretCallbacks cb;
    cb.ctx = (__bridge void *)self;
    cb.store_secret = k93_desk_host_secrets_store_cb;
    cb.load_secret = k93_desk_host_secrets_load_cb;
    cb.delete_secret = k93_desk_host_secrets_delete_cb;
    return cb;
}

- (int)loadStore:(K93DeskHostStore *)store
        fromPath:(NSString *)path
   migratedCount:(nullable size_t *)outMigratedCount {
    if (!store || path.length == 0) {
        if (outMigratedCount) {
            *outMigratedCount = 0u;
        }
        return -1;
    }
    K93DeskSecretCallbacks cb = [self makeCallbacks];
    return k93_desk_host_store_load_file_with_secrets(store, path.UTF8String, &cb, outMigratedCount);
}

- (BOOL)saveStore:(const K93DeskHostStore *)store
           toPath:(NSString *)path {
    if (!store || path.length == 0) {
        return NO;
    }
    K93DeskSecretCallbacks cb = [self makeCallbacks];
    return k93_desk_host_store_save_file_with_secrets(store, path.UTF8String, &cb) == 0;
}

- (BOOL)deleteSecretForHostId:(NSString *)hostId {
    if (hostId.length == 0) {
        return YES;
    }
    NSError *err = nil;
    return [self.secretStore deleteSecretForAccount:hostId service:self.serviceName error:&err];
}

- (BOOL)storeSecret:(NSString *)secret
          forHostId:(NSString *)hostId
              error:(NSError * _Nullable * _Nullable)error {
    if (hostId.length == 0) {
        return NO;
    }
    if (secret.length == 0) {
        return [self.secretStore deleteSecretForAccount:hostId service:self.serviceName error:error];
    }
    return [self.secretStore migratePlaintextSecret:secret
                                         forAccount:hostId
                                            service:self.serviceName
                                              error:error];
}

- (nullable NSString *)secretForHostId:(NSString *)hostId
                                 error:(NSError * _Nullable * _Nullable)error {
    if (hostId.length == 0) {
        return nil;
    }
    return [self.secretStore stringForAccount:hostId service:self.serviceName error:error];
}

@end
