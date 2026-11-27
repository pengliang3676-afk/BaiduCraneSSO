#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <os/log.h>
#include "fishhook.h"

static NSString * const kShareGroup = @"B83JBVZ6M5.com.baidu.shareLoginAccount";
static NSString * const kShareSuffix = @"com.baidu.shareLoginAccount";

static OSStatus (*orig_SecItemCopyMatching)(CFDictionaryRef, CFTypeRef *);
static OSStatus (*orig_SecItemAdd)(CFDictionaryRef, CFTypeRef *);
static OSStatus (*orig_SecItemUpdate)(CFDictionaryRef, CFDictionaryRef);
static OSStatus (*orig_SecItemDelete)(CFDictionaryRef);

static void BDLog(NSString *msg) {
    NSLog(@"[BaiduCraneSSO-app] %@", msg);
}

static BOOL BDIsShareGroup(CFTypeRef group) {
    if (!group || CFGetTypeID(group) != CFStringGetTypeID()) {
        return NO;
    }
    return [(__bridge NSString *)group containsString:kShareSuffix];
}

static NSString *BDBundleID(void) {
    return [[NSBundle mainBundle] bundleIdentifier];
}

static BOOL BDIsNetdisk(void) {
    return [BDBundleID() isEqualToString:@"com.baidu.netdisk"];
}

static BOOL BDIsOfficial(void) {
    return [BDBundleID() isEqualToString:@"com.baidu.BaiduMobile"];
}

static BOOL BDKeepShareItem(void) {
    NSString *bid = BDBundleID();
    return [bid isEqualToString:@"com.baidu.BaiduMobile"]
        || [bid isEqualToString:@"com.baidu.BaiduMobileInfo"]
        || [bid isEqualToString:@"com.baidu.netdisk"];
}

static BOOL BDIsShareQuery(CFDictionaryRef query) {
    if (!query || CFGetTypeID(query) != CFDictionaryGetTypeID()) {
        return NO;
    }
    if (BDIsShareGroup(CFDictionaryGetValue(query, kSecAttrAccessGroup))) {
        return YES;
    }
    id svc = (__bridge id)CFDictionaryGetValue(query, kSecAttrService);
    id acc = (__bridge id)CFDictionaryGetValue(query, kSecAttrAccount);
    NSString *svcText = [svc isKindOfClass:[NSString class]] ? svc : nil;
    NSString *accText = [acc isKindOfClass:[NSString class]] ? acc : nil;
    return [svcText containsString:@"sapi_share_login"] || [accText containsString:@"sapi_share_login"];
}

static CFDictionaryRef BDCanonQuery(CFDictionaryRef query) {
    if (!BDIsShareQuery(query)) {
        return query;
    }
    CFStringRef canon = (__bridge CFStringRef)kShareGroup;
    CFTypeRef grp = CFDictionaryGetValue(query, kSecAttrAccessGroup);
    if (grp && CFGetTypeID(grp) == CFStringGetTypeID() && CFEqual(grp, canon)) {
        return query;
    }
    CFMutableDictionaryRef copy = CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, query);
    CFDictionarySetValue(copy, kSecAttrAccessGroup, canon);
    return copy;
}

static OSStatus hook_SecItemCopyMatching(CFDictionaryRef query, CFTypeRef *result) {
    CFDictionaryRef q2 = BDCanonQuery(query);
    OSStatus st = orig_SecItemCopyMatching ? orig_SecItemCopyMatching(q2, result) : errSecNotAvailable;
    if (q2 != query) {
        CFRelease(q2);
    }
    return st;
}

static OSStatus hook_SecItemAdd(CFDictionaryRef attrs, CFTypeRef *result) {
    if (BDIsNetdisk() && BDIsShareQuery(attrs)) {
        BDLog(@"skip netdisk share add");
        return errSecSuccess;
    }
    CFDictionaryRef q2 = BDCanonQuery(attrs);
    OSStatus st = orig_SecItemAdd ? orig_SecItemAdd(q2, result) : errSecNotAvailable;
    if (st == errSecDuplicateItem && BDIsOfficial() && orig_SecItemUpdate) {
        CFMutableDictionaryRef upd = CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, q2);
        CFDictionaryRemoveValue(upd, kSecClass);
        CFDictionaryRemoveValue(upd, kSecAttrAccessGroup);
        CFDictionaryRemoveValue(upd, kSecAttrAccount);
        CFDictionaryRemoveValue(upd, kSecAttrService);
        st = orig_SecItemUpdate(q2, upd);
        CFRelease(upd);
    }
    if (q2 != attrs) {
        CFRelease(q2);
    }
    return st;
}

static OSStatus hook_SecItemUpdate(CFDictionaryRef query, CFDictionaryRef attrs) {
    if (BDIsNetdisk() && BDIsShareQuery(query)) {
        BDLog(@"skip netdisk share update");
        return errSecSuccess;
    }
    CFDictionaryRef q2 = BDCanonQuery(query);
    OSStatus st = orig_SecItemUpdate ? orig_SecItemUpdate(q2, attrs) : errSecNotAvailable;
    if (q2 != query) {
        CFRelease(q2);
    }
    return st;
}

static OSStatus hook_SecItemDelete(CFDictionaryRef query) {
    if (BDKeepShareItem() && BDIsShareQuery(query)) {
        BDLog(@"skip share delete");
        return errSecSuccess;
    }
    CFDictionaryRef q2 = BDCanonQuery(query);
    OSStatus st = orig_SecItemDelete ? orig_SecItemDelete(q2) : errSecNotAvailable;
    if (q2 != query) {
        CFRelease(q2);
    }
    return st;
}

__attribute__((constructor))
static void BDAppInjectInit(void) {
    BDLog(@"init 2.4.2 TrollFools dylib");
    struct rebinding binds[] = {
        {"SecItemCopyMatching", (void *)hook_SecItemCopyMatching, (void **)&orig_SecItemCopyMatching},
        {"SecItemAdd", (void *)hook_SecItemAdd, (void **)&orig_SecItemAdd},
        {"SecItemUpdate", (void *)hook_SecItemUpdate, (void **)&orig_SecItemUpdate},
        {"SecItemDelete", (void *)hook_SecItemDelete, (void **)&orig_SecItemDelete},
    };
    rebind_symbols(binds, sizeof(binds) / sizeof(binds[0]));
}
