#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <string.h>

static NSString * const kShareGroup = @"B83JBVZ6M5.com.baidu.shareLoginAccount";
static NSString * const kShareSuffix = @"com.baidu.shareLoginAccount";

static BOOL BDIsShareGroup(id group) {
    if (![group isKindOfClass:[NSString class]]) {
        return NO;
    }
    NSString *value = (NSString *)group;
    return [value isEqualToString:kShareGroup] || [value hasSuffix:kShareSuffix];
}

static void *(*BDMSHookFunction)(void *symbol, void *replace, void **result);
static void *(*BDMSFindSymbol)(const void *image, const char *name);
static const void *(*BDMSGetImageByName)(const char *file);

static const void *BDCraneSupportImage(void) {
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const char *name = _dyld_get_image_name(i);
        if (name && strstr(name, "CraneSupport.dylib")) {
            if (BDMSGetImageByName) {
                const void *image = BDMSGetImageByName(name);
                if (image) {
                    return image;
                }
            }
            return (const void *)_dyld_get_image_header(i);
        }
    }
    return NULL;
}

static CFTypeRef (*orig_getSecurityAccessGroupsToIgnore)(void);

static void BDAppendGroup(CFMutableArrayRef array, CFStringRef group) {
    CFIndex count = CFArrayGetCount(array);
    if (!CFArrayContainsValue(array, CFRangeMake(0, count), group)) {
        CFArrayAppendValue(array, group);
    }
}

static CFTypeRef hook_getSecurityAccessGroupsToIgnore(void) {
    CFTypeRef original = orig_getSecurityAccessGroupsToIgnore ? orig_getSecurityAccessGroupsToIgnore() : NULL;
    CFStringRef g1 = (__bridge CFStringRef)kShareGroup;
    CFStringRef g2 = (__bridge CFStringRef)kShareSuffix;

    if (!original) {
        CFStringRef values[2] = { g1, g2 };
        return CFArrayCreate(kCFAllocatorDefault, (const void **)values, 2, &kCFTypeArrayCallBacks);
    }

    if (CFGetTypeID(original) == CFArrayGetTypeID()) {
        CFMutableArrayRef copy = CFArrayCreateMutableCopy(kCFAllocatorDefault, 0, original);
        BDAppendGroup(copy, g1);
        BDAppendGroup(copy, g2);
        return copy;
    }

    if (CFGetTypeID(original) == CFSetGetTypeID()) {
        CFMutableSetRef copy = CFSetCreateMutableCopy(kCFAllocatorDefault, 0, original);
        CFSetAddValue(copy, g1);
        CFSetAddValue(copy, g2);
        return copy;
    }

    return original;
}

static id (*orig_createUpdatedAccessGroup)(id group, id container);

static id hook_createUpdatedAccessGroup(id group, id container) {
    if (BDIsShareGroup(group)) {
        return group;
    }
    return orig_createUpdatedAccessGroup(group, container);
}

static void BDHook(void) {
    BDMSHookFunction = dlsym(RTLD_DEFAULT, "MSHookFunction");
    BDMSFindSymbol = dlsym(RTLD_DEFAULT, "MSFindSymbol");
    BDMSGetImageByName = dlsym(RTLD_DEFAULT, "MSGetImageByName");
    if (!BDMSHookFunction || !BDMSFindSymbol) {
        return;
    }

    const void *image = BDCraneSupportImage();
    if (!image) {
        return;
    }

    void *ignore = BDMSFindSymbol(image, "_getSecurityAccessGroupsToIgnore");
    if (ignore) {
        BDMSHookFunction(ignore, (void *)hook_getSecurityAccessGroupsToIgnore, (void **)&orig_getSecurityAccessGroupsToIgnore);
    }

    void *update = BDMSFindSymbol(image, "_createUpdatedAccessGroup");
    if (update) {
        BDMSHookFunction(update, (void *)hook_createUpdatedAccessGroup, (void **)&orig_createUpdatedAccessGroup);
    }
}

__attribute__((constructor))
static void BDInit(void) {
    BDHook();
}
