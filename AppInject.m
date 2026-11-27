#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <dlfcn.h>
#include "fishhook.h"

static NSString * const kShareSuffix = @"com.baidu.shareLoginAccount";

static OSStatus (*orig_SecItemDelete)(CFDictionaryRef);

static void BDLog(NSString *msg) {
    NSLog(@"[BaiduCraneSSO-app] %@", msg);
}

static BOOL BDIsLite(void) {
    return [[[NSBundle mainBundle] bundleIdentifier] isEqualToString:@"com.baidu.BaiduMobileInfo"];
}

static BOOL BDIsShareQuery(CFDictionaryRef query) {
    if (!query || CFGetTypeID(query) != CFDictionaryGetTypeID()) {
        return NO;
    }
    CFTypeRef group = CFDictionaryGetValue(query, kSecAttrAccessGroup);
    if (group && CFGetTypeID(group) == CFStringGetTypeID() && [(__bridge NSString *)group containsString:kShareSuffix]) {
        return YES;
    }
    id svc = (__bridge id)CFDictionaryGetValue(query, kSecAttrService);
    id acc = (__bridge id)CFDictionaryGetValue(query, kSecAttrAccount);
    NSString *svcText = [svc isKindOfClass:[NSString class]] ? svc : nil;
    NSString *accText = [acc isKindOfClass:[NSString class]] ? acc : nil;
    return [svcText containsString:@"sapi_share_login"] || [accText containsString:@"sapi_share_login"];
}

static OSStatus hook_SecItemDelete(CFDictionaryRef query) {
    if (BDIsShareQuery(query)) {
        BDLog(@"lite keep share item");
        return errSecSuccess;
    }
    return orig_SecItemDelete ? orig_SecItemDelete(query) : errSecNotAvailable;
}

__attribute__((constructor))
static void BDAppInjectInit(void) {
    if (!BDIsLite()) {
        BDLog(@"init 2.5.0 passthrough");
        return;
    }
    typedef void *(*BDHookFn)(void *, void *, void **);
    BDHookFn ms = (BDHookFn)dlsym(RTLD_DEFAULT, "MSHookFunction");
    void *sym = dlsym(RTLD_DEFAULT, "SecItemDelete");
    if (ms && sym) {
        ms(sym, (void *)hook_SecItemDelete, (void **)&orig_SecItemDelete);
        BDLog(@"init 2.5.0 lite keep share item");
        return;
    }
    struct rebinding binds[] = {
        {"SecItemDelete", (void *)hook_SecItemDelete, (void **)&orig_SecItemDelete},
    };
    rebind_symbols(binds, sizeof(binds) / sizeof(binds[0]));
    BDLog(@"init 2.5.0 lite fishhook");
}
