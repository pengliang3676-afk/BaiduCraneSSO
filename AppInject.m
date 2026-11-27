#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#include "fishhook.h"

static NSString * const kShareSuffix = @"com.baidu.shareLoginAccount";

static OSStatus (*orig_SecItemDelete)(CFDictionaryRef);
static int BDHooked = 0;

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

static void BDTryHook(void) {
    if (BDHooked) {
        return;
    }
    typedef void *(*BDHookFn)(void *, void *, void **);
    BDHookFn ms = (BDHookFn)dlsym(RTLD_DEFAULT, "MSHookFunction");
    void *sym = dlsym(RTLD_DEFAULT, "SecItemDelete");
    if (!ms || !sym) {
        return;
    }
    ms(sym, (void *)hook_SecItemDelete, (void **)&orig_SecItemDelete);
    BDHooked = 1;
    BDLog(@"lite keep share item hooked");
}

static void BDImage(const struct mach_header *mh, intptr_t slide) {
    (void)mh;
    (void)slide;
    BDTryHook();
}

__attribute__((constructor))
static void BDAppInjectInit(void) {
    if (!BDIsLite()) {
        BDLog(@"init 2.5.4 passthrough");
        return;
    }
    BDTryHook();
    if (!BDHooked) {
        _dyld_register_func_for_add_image(BDImage);
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            if (!BDHooked) {
                struct rebinding binds[] = {
                    {"SecItemDelete", (void *)hook_SecItemDelete, (void **)&orig_SecItemDelete},
                };
                rebind_symbols(binds, sizeof(binds) / sizeof(binds[0]));
                BDLog(@"init 2.5.4 lite fishhook");
            }
        });
    }
}
