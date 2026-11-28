#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#import <os/log.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/nlist.h>
#import <string.h>
#import <stdio.h>
#import <dispatch/dispatch.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <Security/Security.h>
#import <spawn.h>
#import <sys/wait.h>
#import <unistd.h>
#import <sys/stat.h>

extern int proc_listallpids(void *buffer, int buffersize);
extern int proc_pidpath(int pid, void *buffer, uint32_t buffersize);

static NSString * const kShareGroup = @"B83JBVZ6M5.com.baidu.shareLoginAccount";
static NSString * const kShareSuffix = @"com.baidu.shareLoginAccount";
static os_log_t BDLog;

static void BDLogMsg(NSString *msg) {
    if (!BDLog) {
        BDLog = os_log_create("com.codex.baiducranesso", "hook");
    }
    os_log(BDLog, "%{public}@", msg);
    NSLog(@"[BaiduCraneSSO] %@", msg);
    mkdir("/var/mobile/Media/Downloads/BaiduCraneInject", 0755);
    const char *paths[] = {
        "/var/mobile/Media/Downloads/BaiduCraneInject/runtime.txt",
        "/var/jb/tmp/baiducranesso.log",
        "/tmp/baiducranesso.log",
        "/var/tmp/baiducranesso.log",
        NULL
    };
    NSString *line = [NSString stringWithFormat:@"%@\n", msg];
    for (int i = 0; paths[i]; i++) {
        FILE *fp = fopen(paths[i], "a");
        if (!fp) {
            continue;
        }
        fputs(line.UTF8String, fp);
        fclose(fp);
    }
}

static BOOL BDIsShareGroup(CFTypeRef group) {
    if (!group || CFGetTypeID(group) != CFStringGetTypeID()) {
        return NO;
    }
    NSString *value = (__bridge NSString *)group;
    return [value containsString:kShareSuffix];
}

static void *(*BDMSHookFunction)(void *symbol, void *replace, void **result);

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
static CFTypeRef gIgnoreList = NULL;

static void BDAppendGroup(CFMutableArrayRef array, CFStringRef group) {
    CFIndex count = CFArrayGetCount(array);
    if (!CFArrayContainsValue(array, CFRangeMake(0, count), group)) {
        CFArrayAppendValue(array, group);
    }
}

static CFTypeRef hook_getSecurityAccessGroupsToIgnore(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        // Only skip Crane remap for official/Lite's B83 group.
        // Netdisk's LKD5676Y5W.com.baidu.shareLoginAccount must still go through
        // createUpdatedAccessGroup so we can canonicalize it onto B83.
        CFStringRef g1 = (__bridge CFStringRef)kShareGroup;
        CFTypeRef original = orig_getSecurityAccessGroupsToIgnore ? orig_getSecurityAccessGroupsToIgnore() : NULL;
        if (original && CFGetTypeID(original) == CFArrayGetTypeID()) {
            CFMutableArrayRef copy = CFArrayCreateMutableCopy(kCFAllocatorDefault, 0, original);
            BDAppendGroup(copy, g1);
            gIgnoreList = copy;
        } else if (original && CFGetTypeID(original) == CFSetGetTypeID()) {
            CFMutableSetRef copy = CFSetCreateMutableCopy(kCFAllocatorDefault, 0, original);
            CFSetAddValue(copy, g1);
            gIgnoreList = copy;
        } else {
            CFStringRef values[1] = { g1 };
            gIgnoreList = CFArrayCreate(kCFAllocatorDefault, (const void **)values, 1, &kCFTypeArrayCallBacks);
        }
        BDLogMsg(@"cached ignore list with official shareLoginAccount only");
    });
    return gIgnoreList;
}

static CFStringRef (*orig_createUpdatedAccessGroup)(CFTypeRef group, CFTypeRef other, CFTypeRef container);

static BOOL BDIsOfficialShareGroup(CFTypeRef group) {
    if (!group || CFGetTypeID(group) != CFStringGetTypeID()) {
        return NO;
    }
    return [(__bridge NSString *)group containsString:kShareGroup];
}

static CFStringRef hook_createUpdatedAccessGroup(CFTypeRef group, CFTypeRef other, CFTypeRef container) {
    if (BDIsOfficialShareGroup(group) || BDIsOfficialShareGroup(other) || BDIsOfficialShareGroup(container)) {
        CFStringRef canon = (__bridge CFStringRef)kShareGroup;
        CFRetain(canon);
        BDLogMsg(@"share group left unsuffixed");
        return canon;
    }
    if (!orig_createUpdatedAccessGroup) {
        return group ? (CFStringRef)CFRetain(group) : NULL;
    }
    return orig_createUpdatedAccessGroup(group, other, container);
}

static BOOL BDArrayHasShare(CFArrayRef array) {
    if (!array || CFGetTypeID(array) != CFArrayGetTypeID()) {
        return NO;
    }
    CFIndex count = CFArrayGetCount(array);
    for (CFIndex i = 0; i < count; i++) {
        if (BDIsShareGroup(CFArrayGetValueAtIndex(array, i))) {
            return YES;
        }
    }
    return NO;
}

static CFArrayRef BDEnsureCanonGroups(CFArrayRef array) {
    if (!BDArrayHasShare(array)) {
        return NULL;
    }
    CFStringRef canon = (__bridge CFStringRef)kShareGroup;
    CFIndex count = CFArrayGetCount(array);
    if (CFArrayContainsValue(array, CFRangeMake(0, count), canon)) {
        return NULL;
    }
    CFMutableArrayRef copy = CFArrayCreateMutableCopy(kCFAllocatorDefault, 0, array);
    CFArrayAppendValue(copy, canon);
    return copy;
}

static CFTypeRef (*orig_SecTaskCopyValueForEntitlement)(void *task, CFStringRef entitlement, CFErrorRef *error);

static CFTypeRef hook_SecTaskCopyValueForEntitlement(void *task, CFStringRef entitlement, CFErrorRef *error) {
    CFTypeRef result = orig_SecTaskCopyValueForEntitlement ? orig_SecTaskCopyValueForEntitlement(task, entitlement, error) : NULL;
    if (!result || !entitlement || CFGetTypeID(result) != CFArrayGetTypeID()) {
        return result;
    }
    if (![(__bridge NSString *)entitlement isEqualToString:@"keychain-access-groups"]) {
        return result;
    }
    CFArrayRef extra = BDEnsureCanonGroups((CFArrayRef)result);
    if (!extra) {
        return result;
    }
    CFRelease(result);
    BDLogMsg(@"entitlement added official shareLoginAccount");
    return extra;
}

static CFDictionaryRef (*orig_SecTaskCopyValuesForEntitlements)(void *task, CFArrayRef entitlements, CFErrorRef *error);

static CFDictionaryRef hook_SecTaskCopyValuesForEntitlements(void *task, CFArrayRef entitlements, CFErrorRef *error) {
    CFDictionaryRef result = orig_SecTaskCopyValuesForEntitlements ? orig_SecTaskCopyValuesForEntitlements(task, entitlements, error) : NULL;
    if (!result || CFGetTypeID(result) != CFDictionaryGetTypeID()) {
        return result;
    }
    CFStringRef key = CFSTR("keychain-access-groups");
    CFArrayRef extra = BDEnsureCanonGroups(CFDictionaryGetValue(result, key));
    if (!extra) {
        return result;
    }
    CFMutableDictionaryRef copy = CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, result);
    CFDictionarySetValue(copy, key, extra);
    CFRelease(extra);
    CFRelease(result);
    BDLogMsg(@"entitlements dict added official shareLoginAccount");
    return copy;
}

static void BDHookSymbol(const struct mach_header_64 *mh, const char *name, void *replace, void **orig) {
    if (*orig) {
        return;
    }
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

static void BDHookCrane(const struct mach_header_64 *mh, const char *imageName) {
    BDLogMsg([NSString stringWithFormat:@"crane image=%s", imageName]);
    BDHookSymbol(mh, "getSecurityAccessGroupsToIgnore", (void *)hook_getSecurityAccessGroupsToIgnore, (void **)&orig_getSecurityAccessGroupsToIgnore);
    BDHookSymbol(mh, "createUpdatedAccessGroup", (void *)hook_createUpdatedAccessGroup, (void **)&orig_createUpdatedAccessGroup);
}

static void BDAddImage(const struct mach_header *mh, intptr_t slide) {
    (void)slide;
    Dl_info info;
    if (!dladdr(mh, &info) || !info.dli_fname) {
        return;
    }
    if (strstr(info.dli_fname, "CraneSupport.dylib") || strstr(info.dli_fname, "libcrane.dylib")) {
        BDHookCrane((const struct mach_header_64 *)mh, info.dli_fname);
    }
}

static void BDFileLog(NSString *msg) {
    NSString *path = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/baiducranesso.log"];
    NSString *line = [NSString stringWithFormat:@"%@\n", msg];
    NSFileHandle *handle = [NSFileHandle fileHandleForWritingAtPath:path];
    if (!handle) {
        [line writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
        return;
    }
    [handle seekToEndOfFile];
    [handle writeData:[line dataUsingEncoding:NSUTF8StringEncoding]];
    [handle closeFile];
}

static void BDDiag(NSString *msg) {
    BDLogMsg(msg);
    BDFileLog(msg);
}

static NSString *BDMetaValue(CFTypeRef val) {
    if (!val) {
        return nil;
    }
    CFTypeID tid = CFGetTypeID(val);
    if (tid == CFStringGetTypeID()) {
        return (__bridge NSString *)val;
    }
    if (tid == CFNumberGetTypeID()) {
        return [(__bridge NSNumber *)val stringValue];
    }
    if (tid == CFDataGetTypeID()) {
        CFIndex n = CFDataGetLength((CFDataRef)val);
        const UInt8 *p = CFDataGetBytePtr((CFDataRef)val);
        BOOL printable = n > 0 && n <= 64;
        for (CFIndex i = 0; printable && i < n; i++) {
            if (p[i] < 32 || p[i] > 126) {
                printable = NO;
            }
        }
        if (printable) {
            return [[NSString alloc] initWithBytes:p length:(NSUInteger)n encoding:NSUTF8StringEncoding];
        }
        return [NSString stringWithFormat:@"data:%ld", (long)n];
    }
    if (tid == CFBooleanGetTypeID()) {
        return CFBooleanGetValue((CFBooleanRef)val) ? @"true" : @"false";
    }
    return NSStringFromClass([(__bridge id)val class]);
}

static NSString *BDQueryMeta(CFDictionaryRef query) {
    if (!query || CFGetTypeID(query) != CFDictionaryGetTypeID()) {
        return @"<bad>";
    }
    NSMutableArray *parts = [NSMutableArray array];
    const void *keys[] = {
        kSecClass, kSecAttrService, kSecAttrAccount, kSecAttrAccessGroup,
        kSecAttrLabel, kSecAttrGeneric, kSecAttrSynchronizable
    };
    const char *names[] = { "class", "svc", "acc", "grp", "label", "gen", "sync" };
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
        NSString *meta = BDMetaValue(CFDictionaryGetValue(query, keys[i]));
        if (meta.length > 0) {
            [parts addObject:[NSString stringWithFormat:@"%s=%@", names[i], meta]];
        }
    }
    return parts.count ? [parts componentsJoinedByString:@" "] : @"<empty>";
}

static NSUInteger BDResultCount(CFTypeRef result) {
    if (!result) {
        return 0;
    }
    if (CFGetTypeID(result) == CFArrayGetTypeID()) {
        return (NSUInteger)CFArrayGetCount((CFArrayRef)result);
    }
    return 1;
}

static OSStatus (*orig_SecItemCopyMatching)(CFDictionaryRef, CFTypeRef *);
static OSStatus (*orig_SecItemAdd)(CFDictionaryRef, CFTypeRef *);
static OSStatus (*orig_SecItemUpdate)(CFDictionaryRef, CFDictionaryRef);
static OSStatus (*orig_SecItemDelete)(CFDictionaryRef);

static BOOL BDIsShareQuery(CFDictionaryRef query) {
    if (!query || CFGetTypeID(query) != CFDictionaryGetTypeID()) {
        return NO;
    }
    if (BDIsShareGroup(CFDictionaryGetValue(query, kSecAttrAccessGroup))) {
        return YES;
    }
    NSString *svc = BDMetaValue(CFDictionaryGetValue(query, kSecAttrService));
    NSString *acc = BDMetaValue(CFDictionaryGetValue(query, kSecAttrAccount));
    return [svc containsString:@"sapi_share_login"] || [acc containsString:@"sapi_share_login"];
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

static void BDLogShare(NSString *op, CFDictionaryRef query, OSStatus st, NSUInteger n) {
    if (!BDIsShareQuery(query) && st == errSecSuccess) {
        return;
    }
    if (!BDIsShareQuery(query) && st != errSecSuccess && st != errSecItemNotFound) {
        return;
    }
    if (!BDIsShareQuery(query)) {
        return;
    }
    BDDiag([NSString stringWithFormat:@"%@ %@ st=%d n=%lu", op, BDQueryMeta(query), (int)st, (unsigned long)n]);
}

static OSStatus hook_SecItemCopyMatching(CFDictionaryRef query, CFTypeRef *result) {
    CFDictionaryRef q2 = BDCanonQuery(query);
    OSStatus st = orig_SecItemCopyMatching ? orig_SecItemCopyMatching(q2, result) : errSecNotAvailable;
    BDLogShare(@"kc copy", q2, st, BDResultCount(result ? *result : NULL));
    if (q2 != query) {
        CFRelease(q2);
    }
    return st;
}

static int BDAppKind = 0;

static BOOL BDIsNetdiskApp(void) {
    return BDAppKind == 3;
}

static OSStatus hook_SecItemAdd(CFDictionaryRef attrs, CFTypeRef *result) {
    if (BDIsNetdiskApp() && BDIsShareQuery(attrs)) {
        BDDiag(@"skip netdisk share add");
        return errSecSuccess;
    }
    CFDictionaryRef q2 = BDCanonQuery(attrs);
    OSStatus st = orig_SecItemAdd ? orig_SecItemAdd(q2, result) : errSecNotAvailable;
    if (st == errSecDuplicateItem && BDAppKind == 1 && orig_SecItemDelete && orig_SecItemAdd) {
        orig_SecItemDelete(q2);
        st = orig_SecItemAdd(q2, result);
    }
    BDLogShare(@"kc add", q2, st, 0);
    if (q2 != attrs) {
        CFRelease(q2);
    }
    return st;
}

static OSStatus hook_SecItemUpdate(CFDictionaryRef query, CFDictionaryRef attrs) {
    if (BDIsNetdiskApp() && BDIsShareQuery(query)) {
        BDDiag(@"skip netdisk share update");
        return errSecSuccess;
    }
    CFDictionaryRef q2 = BDCanonQuery(query);
    OSStatus st = orig_SecItemUpdate ? orig_SecItemUpdate(q2, attrs) : errSecNotAvailable;
    BDLogShare(@"kc update", q2, st, 0);
    if (q2 != query) {
        CFRelease(q2);
    }
    return st;
}

static OSStatus hook_SecItemDelete(CFDictionaryRef query) {
    if ((BDAppKind == 2 || BDAppKind == 4) && BDIsShareQuery(query)) {
        BDDiag(@"keep share item");
        return errSecSuccess;
    }
    OSStatus st = orig_SecItemDelete ? orig_SecItemDelete(query) : errSecNotAvailable;
    BDLogShare(@"kc delete", query, st, 0);
    return st;
}

static void BDHookC(const char *name, void *replace, void **orig) {
    if (*orig) {
        return;
    }
    void *sym = dlsym(RTLD_DEFAULT, name);
    if (!sym) {
        BDDiag([NSString stringWithFormat:@"missing %s", name]);
        return;
    }
    BDMSHookFunction(sym, replace, orig);
    BDDiag([NSString stringWithFormat:@"hooked %s", name]);
}

static void BDHookSecItem(void) {
    if (!BDMSHookFunction) {
        BDMSHookFunction = dlsym(RTLD_DEFAULT, "MSHookFunction");
    }
    if (!BDMSHookFunction) {
        BDDiag(@"MSHookFunction missing in app");
        return;
    }
    BDHookC("SecItemCopyMatching", (void *)hook_SecItemCopyMatching, (void **)&orig_SecItemCopyMatching);
    BDHookC("SecItemAdd", (void *)hook_SecItemAdd, (void **)&orig_SecItemAdd);
    BDHookC("SecItemUpdate", (void *)hook_SecItemUpdate, (void **)&orig_SecItemUpdate);
    BDHookC("SecItemDelete", (void *)hook_SecItemDelete, (void **)&orig_SecItemDelete);
}

static BOOL BDLooksLogin(NSString *s) {
    NSString *l = s.lowercaseString;
    return [l containsString:@"login"]
        || [l containsString:@"sapi"]
        || [l containsString:@"bduss"]
        || [l containsString:@"token"]
        || [l containsString:@"uid"]
        || [l containsString:@"user"]
        || [l containsString:@"pass"]
        || [l containsString:@"session"]
        || [l containsString:@"account"]
        || [l containsString:@"cookie"]
        || [l containsString:@"auth"]
        || [l containsString:@"share"]
        || [l containsString:@"pan"];
}

static void BDListDir(NSString *path, int depth) {
    NSArray *items = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:path error:nil];
    for (NSString *name in items) {
        BOOL isDir = NO;
        NSString *full = [path stringByAppendingPathComponent:name];
        [[NSFileManager defaultManager] fileExistsAtPath:full isDirectory:&isDir];
        BDDiag([NSString stringWithFormat:@"fs %@%@", full, isDir ? @"/" : @""]);
        if (isDir && depth < 1) {
            BDListDir(full, depth + 1);
        }
    }
}

static void BDDumpSandbox(void) {
    NSString *home = NSHomeDirectory();
    BDDiag([NSString stringWithFormat:@"home=%@", home]);
    NSArray *roots = @[
        [home stringByAppendingPathComponent:@"Documents"],
        [home stringByAppendingPathComponent:@"Library/Preferences"],
        [home stringByAppendingPathComponent:@"Library/Cookies"],
        [home stringByAppendingPathComponent:@"Library/Application Support"]
    ];
    for (NSString *root in roots) {
        BDListDir(root, 0);
    }
    NSDictionary *defaults = [[NSUserDefaults standardUserDefaults] dictionaryRepresentation];
    for (NSString *key in defaults) {
        if (!BDLooksLogin(key)) {
            continue;
        }
        id value = defaults[key];
        NSUInteger len = 0;
        if ([value isKindOfClass:[NSString class]]) {
            len = [value length];
        } else if ([value isKindOfClass:[NSData class]]) {
            len = [value length];
        } else if ([value isKindOfClass:[NSArray class]] || [value isKindOfClass:[NSDictionary class]]) {
            len = [value count];
        }
        BDDiag([NSString stringWithFormat:@"ud %@ class=%@ len=%lu", key, NSStringFromClass([value class]), (unsigned long)len]);
    }
    const char *classes[] = {
        "SAPIMainManager", "SAPILoginShareService", "SAPILoginModel",
        "BDPanLoginManager", "BDPanAccountManager", "BDPanUser",
        "PPNLoginKit.PPNLoginViewController", "PASSFastLoginViewController",
        NULL
    };
    for (int i = 0; classes[i]; i++) {
        BDDiag([NSString stringWithFormat:@"class %s %@", classes[i], objc_getClass(classes[i]) ? @"yes" : @"no"]);
    }
}

static void BDTryShareLogin(void) {
    Class cls = objc_getClass("SAPILoginShareService");
    if (!cls) {
        cls = objc_getClass("SAPIMainManager");
    }
    if (!cls) {
        BDDiag(@"no SAPI share class");
        return;
    }
    id obj = nil;
    const char *names[] = { "sharedInstance", "sharedService", "sharedManager", "defaultManager", NULL };
    for (int i = 0; names[i]; i++) {
        SEL sel = sel_registerName(names[i]);
        if ([cls respondsToSelector:sel]) {
            obj = ((id (*)(id, SEL))objc_msgSend)(cls, sel);
            BDDiag([NSString stringWithFormat:@"share singleton via %s", names[i]]);
            break;
        }
    }
    if (!obj) {
        BDDiag(@"no SAPI share singleton");
        return;
    }
    const char *sels[] = { "tryShareLogin", "checkShareLogin", "syncShareLogin", "startShareLogin", NULL };
    for (int i = 0; sels[i]; i++) {
        SEL sel = sel_registerName(sels[i]);
        if ([obj respondsToSelector:sel]) {
            BDDiag([NSString stringWithFormat:@"call %s", sels[i]]);
            ((void (*)(id, SEL))objc_msgSend)(obj, sel);
        }
    }
}

static void BDHookNetdiskDiag(void) {
    BDHookSecItem();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        BDTryShareLogin();
    });
}

static void BDHookLiteDelete(void) {
    if (!BDMSHookFunction) {
        BDMSHookFunction = dlsym(RTLD_DEFAULT, "MSHookFunction");
    }
    if (!BDMSHookFunction) {
        BDDiag(@"MSHookFunction missing in lite");
        return;
    }
    BDHookC("SecItemDelete", (void *)hook_SecItemDelete, (void **)&orig_SecItemDelete);
}

static void BDHookApp(const char *exe) {
    BDDiag([NSString stringWithFormat:@"app init 2.5.8 exe=%s", exe]);
    if (strstr(exe, "BaiduLite")) {
        BDAppKind = 2;
        BDHookLiteDelete();
    }
}

static pid_t BDFindExe(const char *suffix) {
    int estimate = proc_listallpids(NULL, 0);
    if (estimate <= 0) {
        return 0;
    }
    estimate += 32;
    pid_t *pids = calloc((size_t)estimate, sizeof(pid_t));
    if (!pids) {
        return 0;
    }
    int count = proc_listallpids(pids, estimate * (int)sizeof(pid_t));
    if (count > estimate) {
        count = estimate;
    }
    if (count < 0) {
        count = 0;
    }
    pid_t found = 0;
    size_t suffixLen = strlen(suffix);
    for (int i = 0; i < count; i++) {
        char path[1024];
        if (proc_pidpath(pids[i], path, sizeof(path)) <= 0) {
            continue;
        }
        size_t n = strlen(path);
        if (n >= suffixLen && strcmp(path + n - suffixLen, suffix) == 0) {
            found = pids[i];
            break;
        }
    }
    free(pids);
    return found;
}

static int BDRunInject(const char *tool, pid_t pid, const char *dylib) {
    char pidbuf[32];
    snprintf(pidbuf, sizeof(pidbuf), "%d", (int)pid);
    char *argv[] = { (char *)tool, pidbuf, (char *)dylib, NULL };
    pid_t child = 0;
    int rc = posix_spawn(&child, tool, NULL, NULL, argv, NULL);
    if (rc != 0) {
        return rc;
    }
    int status = 0;
    if (waitpid(child, &status, 0) < 0) {
        return 255;
    }
    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    return 256;
}

// cranehelperd is the process that actually loads CraneSupport into securityd.
// ElleKit's securityd filter never mapped this dylib, so follow that injector.
static void BDInjectSecurityd(void) {
    static pid_t donePid = 0;
    static pid_t loggedPid = 0;
    pid_t pid = BDFindExe("/usr/libexec/securityd");
    if (pid <= 0 || pid == donePid) {
        return;
    }
    const char *tools[] = {
        "/usr/bin/cynject",
        "/usr/bin/cynject.old",
        "/usr/libexec/libhooker/libsyringe",
        NULL
    };
    const char *tool = NULL;
    for (int i = 0; tools[i]; i++) {
        if (access(tools[i], X_OK) == 0) {
            tool = tools[i];
            break;
        }
    }
    if (!tool) {
        if (loggedPid != pid) {
            BDLogMsg(@"inject tool missing");
            loggedPid = pid;
        }
        return;
    }
    const char *paths[] = {
        "/Library/MobileSubstrate/DynamicLibraries/AAABaiduCraneSSOSecurityd.dylib",
        "/var/jb/Library/MobileSubstrate/DynamicLibraries/AAABaiduCraneSSOSecurityd.dylib",
        NULL
    };
    int rc = 1;
    const char *used = NULL;
    for (int i = 0; paths[i]; i++) {
        if (access(paths[i], R_OK) != 0) {
            continue;
        }
        rc = BDRunInject(tool, pid, paths[i]);
        used = paths[i];
        if (rc == 0) {
            break;
        }
    }
    if (rc == 0) {
        donePid = pid;
        BDLogMsg([NSString stringWithFormat:@"inject securityd pid=%d via %s path=%s", (int)pid, tool, used]);
    } else if (loggedPid != pid) {
        BDLogMsg([NSString stringWithFormat:@"inject securityd pid=%d via %s rc=%d", (int)pid, tool, rc]);
        loggedPid = pid;
    }
}

static void BDStartSecuritydWatch(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        BDInjectSecurityd();
        dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_global_queue(QOS_CLASS_UTILITY, 0));
        dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC), 3 * NSEC_PER_SEC, NSEC_PER_SEC);
        dispatch_source_set_event_handler(timer, ^{
            BDInjectSecurityd();
        });
        dispatch_resume(timer);
        static dispatch_source_t held;
        held = timer;
    });
}

static void BDHook(void) {
    BDLog = os_log_create("com.codex.baiducranesso", "hook");
    char exe[1024];
    uint32_t size = sizeof(exe);
    if (_NSGetExecutablePath(exe, &size) != 0) {
        exe[0] = '\0';
    }
    if (strstr(exe, "securityd")) {
        BDMSHookFunction = dlsym(RTLD_DEFAULT, "MSHookFunction");
        if (!BDMSHookFunction) {
            BDLogMsg(@"MSHookFunction missing");
            return;
        }
        BDLogMsg(@"init 2.5.8 securityd");
        BDHookC("SecTaskCopyValueForEntitlement", (void *)hook_SecTaskCopyValueForEntitlement, (void **)&orig_SecTaskCopyValueForEntitlement);
        BDHookC("SecTaskCopyValuesForEntitlements", (void *)hook_SecTaskCopyValuesForEntitlements, (void **)&orig_SecTaskCopyValuesForEntitlements);
        _dyld_register_func_for_add_image(BDAddImage);
        uint32_t imageCount = _dyld_image_count();
        for (uint32_t i = 0; i < imageCount; i++) {
            BDAddImage(_dyld_get_image_header(i), _dyld_get_image_vmaddr_slide(i));
        }
        return;
    }
    if (strstr(exe, "cranehelperd")) {
        BDLogMsg(@"cranehelperd init 2.5.8");
        BDStartSecuritydWatch();
        return;
    }
    BDHookApp(exe);
}

__attribute__((constructor))
static void BDInit(void) {
    BDHook();
}
