#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#import <Security/Security.h>
#import <os/log.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/nlist.h>
#import <string.h>
#import <stdio.h>

static NSString * const kShareGroup = @"B83JBVZ6M5.com.baidu.shareLoginAccount";
static NSString * const kShareSuffix = @"com.baidu.shareLoginAccount";
static os_log_t BDLog;

static void BDLogMsg(NSString *msg) {
    if (!BDLog) {
        BDLog = os_log_create("com.codex.baiducranesso", "hook");
    }
    os_log(BDLog, "%{public}@", msg);
    NSLog(@"[BaiduCraneSSO] %@", msg);
    FILE *fp = fopen("/var/jb/tmp/baiducranesso.log", "a");
    if (fp) {
        NSString *line = [NSString stringWithFormat:@"%@\n", msg];
        fputs(line.UTF8String, fp);
        fclose(fp);
    }
}

static BOOL BDIsShareGroup(id group) {
    if (![group isKindOfClass:[NSString class]]) {
        return NO;
    }
    NSString *value = (NSString *)group;
    return [value containsString:kShareSuffix];
}

static void *(*BDMSHookFunction)(void *symbol, void *replace, void **result);

static const struct mach_header_64 *BDHeaderForName(const char *needle) {
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const char *name = _dyld_get_image_name(i);
        if (name && strstr(name, needle)) {
            return (const struct mach_header_64 *)_dyld_get_image_header(i);
        }
    }
    return NULL;
}

static void *BDFindMachOSymbol(const struct mach_header_64 *mh, const char *wanted) {
    if (!mh || mh->magic != MH_MAGIC_64) {
        return NULL;
    }
    intptr_t slide = 0;
    uint32_t imageCount = _dyld_image_count();
    for (uint32_t i = 0; i < imageCount; i++) {
        if ((const struct mach_header_64 *)_dyld_get_image_header(i) == mh) {
            slide = _dyld_get_image_vmaddr_slide(i);
            break;
        }
    }

    const uint8_t *ptr = (const uint8_t *)mh + sizeof(struct mach_header_64);
    const struct symtab_command *symtab = NULL;
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)ptr;
        if (lc->cmd == LC_SYMTAB) {
            symtab = (const struct symtab_command *)lc;
            break;
        }
        ptr += lc->cmdsize;
    }
    if (!symtab) {
        return NULL;
    }

    const uint8_t *linkedit = NULL;
    ptr = (const uint8_t *)mh + sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)ptr;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            if (strcmp(seg->segname, SEG_LINKEDIT) == 0) {
                linkedit = (const uint8_t *)(seg->vmaddr + slide - seg->fileoff);
            }
        }
        ptr += lc->cmdsize;
    }
    if (!linkedit) {
        return NULL;
    }

    const struct nlist_64 *nlist = (const struct nlist_64 *)(linkedit + symtab->symoff);
    const char *strings = (const char *)(linkedit + symtab->stroff);
    for (uint32_t i = 0; i < symtab->nsyms; i++) {
        if (nlist[i].n_un.n_strx == 0) {
            continue;
        }
        const char *name = strings + nlist[i].n_un.n_strx;
        if (name[0] == '\0') {
            continue;
        }
        if (strcmp(name, wanted) == 0 || strcmp(name + (name[0] == '_' ? 1 : 0), wanted + (wanted[0] == '_' ? 1 : 0)) == 0) {
            return (void *)(nlist[i].n_value + slide);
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
        BDLogMsg([NSString stringWithFormat:@"passthrough group=%@", group]);
        return group;
    }
    return orig_createUpdatedAccessGroup(group, container);
}

static OSStatus (*orig_SecItemCopyMatching)(CFDictionaryRef query, CFTypeRef *result);
static OSStatus (*orig_SecItemAdd)(CFDictionaryRef attributes, CFTypeRef *result);
static OSStatus (*orig_SecItemUpdate)(CFDictionaryRef query, CFDictionaryRef attributesToUpdate);
static OSStatus (*orig_SecItemDelete)(CFDictionaryRef query);
static OSStatus (*craneOrig_SecItemCopyMatching)(CFDictionaryRef query, CFTypeRef *result);
static OSStatus (*craneOrig_SecItemAdd)(CFDictionaryRef attributes, CFTypeRef *result);
static OSStatus (*craneOrig_SecItemUpdate)(CFDictionaryRef query, CFDictionaryRef attributesToUpdate);
static OSStatus (*craneOrig_SecItemDelete)(CFDictionaryRef query);

static CFDictionaryRef BDCanonicalQuery(CFDictionaryRef query) {
    if (!query) {
        return query;
    }
    id group = (__bridge id)CFDictionaryGetValue(query, kSecAttrAccessGroup);
    if (!BDIsShareGroup(group)) {
        return query;
    }
    CFMutableDictionaryRef copy = CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, query);
    CFDictionarySetValue(copy, kSecAttrAccessGroup, (__bridge CFStringRef)kShareGroup);
    return copy;
}

static OSStatus hook_SecItemCopyMatching(CFDictionaryRef query, CFTypeRef *result) {
    CFDictionaryRef canonical = BDCanonicalQuery(query);
    OSStatus (*fn)(CFDictionaryRef, CFTypeRef *) = craneOrig_SecItemCopyMatching ?: orig_SecItemCopyMatching;
    OSStatus status = fn(canonical, result);
    if (canonical != query) {
        CFRelease(canonical);
        BDLogMsg([NSString stringWithFormat:@"CopyMatching share group status=%d", (int)status]);
    }
    return status;
}

static OSStatus hook_SecItemAdd(CFDictionaryRef attributes, CFTypeRef *result) {
    CFDictionaryRef canonical = BDCanonicalQuery(attributes);
    OSStatus (*fn)(CFDictionaryRef, CFTypeRef *) = craneOrig_SecItemAdd ?: orig_SecItemAdd;
    OSStatus status = fn(canonical, result);
    if (canonical != attributes) {
        CFRelease(canonical);
        BDLogMsg([NSString stringWithFormat:@"Add share group status=%d", (int)status]);
    }
    return status;
}

static OSStatus hook_SecItemUpdate(CFDictionaryRef query, CFDictionaryRef attributesToUpdate) {
    CFDictionaryRef canonical = BDCanonicalQuery(query);
    OSStatus (*fn)(CFDictionaryRef, CFDictionaryRef) = craneOrig_SecItemUpdate ?: orig_SecItemUpdate;
    OSStatus status = fn(canonical, attributesToUpdate);
    if (canonical != query) {
        CFRelease(canonical);
    }
    return status;
}

static OSStatus hook_SecItemDelete(CFDictionaryRef query) {
    CFDictionaryRef canonical = BDCanonicalQuery(query);
    OSStatus (*fn)(CFDictionaryRef) = craneOrig_SecItemDelete ?: orig_SecItemDelete;
    OSStatus status = fn(canonical);
    if (canonical != query) {
        CFRelease(canonical);
    }
    return status;
}

static void BDHookSymbol(const struct mach_header_64 *mh, const char *name, void *replace, void **orig) {
    void *sym = BDFindMachOSymbol(mh, name);
    if (!sym && name[0] != '_') {
        char underscored[128];
        snprintf(underscored, sizeof(underscored), "_%s", name);
        sym = BDFindMachOSymbol(mh, underscored);
    }
    if (!sym) {
        BDLogMsg([NSString stringWithFormat:@"missing %s", name]);
        return;
    }
    BDMSHookFunction(sym, replace, orig);
    BDLogMsg([NSString stringWithFormat:@"hooked %s", name]);
}

static void *BDReadPointerSymbol(const struct mach_header_64 *mh, const char *name) {
    void *sym = BDFindMachOSymbol(mh, name);
    if (!sym) {
        char underscored[128];
        snprintf(underscored, sizeof(underscored), "_%s", name);
        sym = BDFindMachOSymbol(mh, underscored);
    }
    if (!sym) {
        return NULL;
    }
    return *(void **)sym;
}

static void BDHookCrane(const struct mach_header_64 *mh) {
    BDHookSymbol(mh, "getSecurityAccessGroupsToIgnore", (void *)hook_getSecurityAccessGroupsToIgnore, (void **)&orig_getSecurityAccessGroupsToIgnore);
    BDHookSymbol(mh, "createUpdatedAccessGroup", (void *)hook_createUpdatedAccessGroup, (void **)&orig_createUpdatedAccessGroup);

    craneOrig_SecItemCopyMatching = BDReadPointerSymbol(mh, "orig__SecItemCopyMatching");
    craneOrig_SecItemAdd = BDReadPointerSymbol(mh, "orig__SecItemAdd");
    craneOrig_SecItemUpdate = BDReadPointerSymbol(mh, "orig__SecItemUpdate");
    craneOrig_SecItemDelete = BDReadPointerSymbol(mh, "orig__SecItemDelete");
    if (craneOrig_SecItemCopyMatching) {
        BDLogMsg(@"got Crane orig SecItem pointers");
    }
}

static void BDHookSecurityd(void) {
    const struct mach_header_64 *mh = BDHeaderForName("/usr/libexec/securityd");
    if (!mh) {
        mh = (const struct mach_header_64 *)_dyld_get_image_header(0);
    }
    BDHookSymbol(mh, "__SecItemCopyMatching", (void *)hook_SecItemCopyMatching, (void **)&orig_SecItemCopyMatching);
    BDHookSymbol(mh, "__SecItemAdd", (void *)hook_SecItemAdd, (void **)&orig_SecItemAdd);
    BDHookSymbol(mh, "__SecItemUpdate", (void *)hook_SecItemUpdate, (void **)&orig_SecItemUpdate);
    BDHookSymbol(mh, "__SecItemDelete", (void *)hook_SecItemDelete, (void **)&orig_SecItemDelete);
}

static void BDAddImage(const struct mach_header *mh, intptr_t slide) {
    (void)slide;
    Dl_info info;
    if (!dladdr(mh, &info) || !info.dli_fname) {
        return;
    }
    if (strstr(info.dli_fname, "CraneSupport.dylib")) {
        BDLogMsg([NSString stringWithFormat:@"CraneSupport=%s", info.dli_fname]);
        BDHookCrane((const struct mach_header_64 *)mh);
    }
}

static void BDHook(void) {
    BDLog = os_log_create("com.codex.baiducranesso", "hook");
    BDMSHookFunction = dlsym(RTLD_DEFAULT, "MSHookFunction");
    if (!BDMSHookFunction) {
        BDLogMsg(@"MSHookFunction missing");
        return;
    }
    BDLogMsg(@"init");
    _dyld_register_func_for_add_image(BDAddImage);
    BDHookSecurityd();
}

__attribute__((constructor))
static void BDInit(void) {
    BDHook();
}
