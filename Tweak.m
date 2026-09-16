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

static NSString * const kShareGroup = @"B83JBVZ6M5.com.baidu.shareLoginAccount";
static NSString * const kShareSuffix = @"com.baidu.shareLoginAccount";
static os_log_t BDLog;

static void BDLogMsg(NSString *msg) {
    if (!BDLog) {
        BDLog = os_log_create("com.codex.baiducranesso", "hook");
    }
    os_log(BDLog, "%{public}@", msg);
    NSLog(@"[BaiduCraneSSO] %@", msg);
    const char *paths[] = {
        "/var/jb/tmp/baiducranesso.log",
        "/tmp/baiducranesso.log",
        "/var/tmp/baiducranesso.log",
        NULL
    };
    for (int i = 0; paths[i]; i++) {
        FILE *fp = fopen(paths[i], "a");
        if (fp) {
            NSString *line = [NSString stringWithFormat:@"%@\n", msg];
            fputs(line.UTF8String, fp);
            fclose(fp);
            break;
        }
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
        CFStringRef g1 = (__bridge CFStringRef)kShareGroup;
        CFStringRef g2 = (__bridge CFStringRef)kShareSuffix;
        CFTypeRef original = orig_getSecurityAccessGroupsToIgnore ? orig_getSecurityAccessGroupsToIgnore() : NULL;
        if (original && CFGetTypeID(original) == CFArrayGetTypeID()) {
            CFMutableArrayRef copy = CFArrayCreateMutableCopy(kCFAllocatorDefault, 0, original);
            BDAppendGroup(copy, g1);
            BDAppendGroup(copy, g2);
            gIgnoreList = copy;
        } else if (original && CFGetTypeID(original) == CFSetGetTypeID()) {
            CFMutableSetRef copy = CFSetCreateMutableCopy(kCFAllocatorDefault, 0, original);
            CFSetAddValue(copy, g1);
            CFSetAddValue(copy, g2);
            gIgnoreList = copy;
        } else {
            CFStringRef values[2] = { g1, g2 };
            gIgnoreList = CFArrayCreate(kCFAllocatorDefault, (const void **)values, 2, &kCFTypeArrayCallBacks);
        }
        BDLogMsg(@"cached ignore list with shareLoginAccount");
    });
    return gIgnoreList;
}

static CFStringRef (*orig_createUpdatedAccessGroup)(CFStringRef group, CFStringRef container);

static CFStringRef hook_createUpdatedAccessGroup(CFStringRef group, CFStringRef container) {
    if (BDIsShareGroup(group)) {
        BDLogMsg(@"passthrough shareLoginAccount");
        if (group) {
            CFRetain(group);
        }
        return group;
    }
    return orig_createUpdatedAccessGroup(group, container);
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

static BOOL BDIsPassScheme(NSString *scheme) {
    if (scheme.length == 0) {
        return NO;
    }
    NSString *s = scheme.lowercaseString;
    return [s isEqualToString:@"baiduboxapp"]
        || [s isEqualToString:@"baiduboxlite"]
        || [s isEqualToString:@"baiduboxappv5"]
        || [s hasPrefix:@"bdnetdisk"]
        || [s isEqualToString:@"baiduyun"]
        || [s isEqualToString:@"baidunetdisk"]
        || [s isEqualToString:@"baiduyunmbox"]
        || [s isEqualToString:@"baidunetdiskshareinvite"];
}

static BOOL (*orig_canOpenURL)(id self, SEL sel, NSURL *url);

static BOOL hook_canOpenURL(id self, SEL sel, NSURL *url) {
    NSString *scheme = url.scheme;
    if (BDIsPassScheme(scheme)) {
        BDLogMsg([NSString stringWithFormat:@"canOpenURL force %@", scheme]);
        return YES;
    }
    if (orig_canOpenURL) {
        return orig_canOpenURL(self, sel, url);
    }
    return NO;
}

static void BDHookCanOpenURL(void) {
    Class cls = objc_getClass("UIApplication");
    if (!cls) {
        BDLogMsg(@"UIApplication missing");
        return;
    }
    Method m = class_getInstanceMethod(cls, @selector(canOpenURL:));
    if (!m) {
        BDLogMsg(@"canOpenURL missing");
        return;
    }
    orig_canOpenURL = (void *)method_setImplementation(m, (IMP)hook_canOpenURL);
    BDLogMsg(@"hooked canOpenURL");
}

static BOOL (*orig_appInstalled)(id self, SEL sel, NSString *bid);

static BOOL hook_appInstalled(id self, SEL sel, NSString *bid) {
    if ([bid containsString:@"BaiduMobile"] || [bid containsString:@"BaiduMobileInfo"]) {
        BDLogMsg([NSString stringWithFormat:@"isInstalled force %@", bid]);
        return YES;
    }
    if (orig_appInstalled) {
        return orig_appInstalled(self, sel, bid);
    }
    return NO;
}

static void BDHookInstalled(void) {
    Class cls = objc_getClass("LSApplicationWorkspace");
    if (!cls) {
        return;
    }
    Method m = class_getInstanceMethod(cls, sel_registerName("applicationIsInstalled:"));
    if (!m) {
        return;
    }
    orig_appInstalled = (void *)method_setImplementation(m, (IMP)hook_appInstalled);
    BDLogMsg(@"hooked applicationIsInstalled");
}

static id BDCall0(id obj, const char *name) {
    if (!obj) {
        return nil;
    }
    SEL sel = sel_registerName(name);
    if (![obj respondsToSelector:sel]) {
        return nil;
    }
    BDLogMsg([NSString stringWithFormat:@"call %@ %s", obj, name]);
    return ((id (*)(id, SEL))objc_msgSend)(obj, sel);
}

static void BDCall1(id obj, const char *name, id arg) {
    if (!obj || !arg) {
        return;
    }
    SEL sel = sel_registerName(name);
    if (![obj respondsToSelector:sel]) {
        return;
    }
    BDLogMsg([NSString stringWithFormat:@"call1 %@ %s", obj, name]);
    ((void (*)(id, SEL, id))objc_msgSend)(obj, sel, arg);
}

static id BDSingleton(const char *clsName) {
    Class cls = objc_getClass(clsName);
    if (!cls) {
        BDLogMsg([NSString stringWithFormat:@"no class %s", clsName]);
        return nil;
    }
    const char *names[] = {
        "sharedManager", "sharedInstance", "sharedService", "sharedEngine",
        "defaultManager", "defaultEngine", "manager", "newManager", NULL
    };
    for (int i = 0; names[i]; i++) {
        SEL sel = sel_registerName(names[i]);
        if ([cls respondsToSelector:sel]) {
            id obj = ((id (*)(id, SEL))objc_msgSend)(cls, sel);
            BDLogMsg([NSString stringWithFormat:@"singleton %s via %s", clsName, names[i]]);
            return obj;
        }
    }
    return nil;
}

static id BDRootVC(void) {
    Class uiapp = objc_getClass("UIApplication");
    if (!uiapp) {
        return nil;
    }
    id app = ((id (*)(id, SEL))objc_msgSend)(uiapp, sel_registerName("sharedApplication"));
    id window = BDCall0(app, "keyWindow");
    if (!window) {
        NSArray *windows = BDCall0(app, "windows");
        if ([windows isKindOfClass:[NSArray class]] && windows.count > 0) {
            window = windows.firstObject;
        }
    }
    return BDCall0(window, "rootViewController");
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

static id BDAllocInit(const char *name) {
    Class cls = objc_getClass(name);
    if (!cls) {
        BDLogMsg([NSString stringWithFormat:@"no class %s", name]);
        return nil;
    }
    id obj = ((id (*)(id, SEL))objc_msgSend)(cls, sel_registerName("alloc"));
    obj = ((id (*)(id, SEL))objc_msgSend)(obj, sel_registerName("init"));
    BDLogMsg([NSString stringWithFormat:@"alloc %s -> %@", name, obj]);
    BDFileLog([NSString stringWithFormat:@"alloc %s -> %@", name, obj]);
    return obj;
}

static void BDPresent(id from, id vc) {
    if (!from || !vc) {
        BDLogMsg(@"present missing from/vc");
        return;
    }
    SEL sel = sel_registerName("presentViewController:animated:completion:");
    id top = from;
    for (int i = 0; i < 8; i++) {
        id presented = BDCall0(top, "presentedViewController");
        if (!presented) {
            break;
        }
        top = presented;
    }
    if (![top respondsToSelector:sel]) {
        BDLogMsg(@"top cannot present");
        return;
    }
    BDLogMsg([NSString stringWithFormat:@"present %@ on %@", vc, top]);
    BDFileLog([NSString stringWithFormat:@"present %@ on %@", vc, top]);
    ((void (*)(id, SEL, id, BOOL, id))objc_msgSend)(top, sel, vc, YES, nil);
}

static void BDDumpClass(const char *clsName) {
    Class cls = objc_getClass(clsName);
    if (!cls) {
        BDFileLog([NSString stringWithFormat:@"missing %s", clsName]);
        return;
    }
    unsigned int count = 0;
    Method *methods = class_copyMethodList(cls, &count);
    for (unsigned int i = 0; i < count && i < 80; i++) {
        NSString *line = [NSString stringWithFormat:@"%s %@", clsName, NSStringFromSelector(method_getName(methods[i]))];
        BDLogMsg(line);
        BDFileLog(line);
    }
    free(methods);
}

static void BDTrySSO(void) {
    BDFileLog(@"try sso 1.9.0");
    const char *dump[] = {
        "PASSFastLoginViewController", "PASSLoginViewController",
        "PASSThirdLoginViewController", "BDCLoginViewController",
        "PPNLoginKit.PPNLoginViewController", "PPNLoginKit.PPNOtherLoginViewController",
        "SAPIMainManager", "SAPILoginShareService", "SAPILoginPlugin",
        NULL
    };
    for (int i = 0; dump[i]; i++) {
        BDDumpClass(dump[i]);
    }

    id root = BDRootVC();
    BDLogMsg([NSString stringWithFormat:@"root=%@", root]);
    BDFileLog([NSString stringWithFormat:@"root=%@", root]);
    const char *vcs[] = {
        "PASSFastLoginViewController",
        "PASSLoginViewController",
        "PPNLoginKit.PPNOtherLoginViewController",
        "BDCLoginViewController",
        NULL
    };
    for (int i = 0; vcs[i]; i++) {
        id vc = BDAllocInit(vcs[i]);
        if (vc) {
            BDPresent(root, vc);
            break;
        }
    }
}

static void BDHookNetdiskSSO(void) {
    BDHookInstalled();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        BDLogMsg(@"try netdisk sso timer");
        @try {
            BDTrySSO();
        } @catch (NSException *ex) {
            BDLogMsg([NSString stringWithFormat:@"sso exception %@", ex.reason]);
        }
    });
}

static void BDHookApp(const char *exe) {
    BDLogMsg([NSString stringWithFormat:@"app init 1.9.0 exe=%s", exe]);
    BDHookCanOpenURL();
    if (strstr(exe, "netdisk")) {
        BDHookNetdiskSSO();
    }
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
        BDLogMsg(@"init 1.9.0 securityd");
        _dyld_register_func_for_add_image(BDAddImage);
        return;
    }
    BDHookApp(exe);
}

__attribute__((constructor))
static void BDInit(void) {
    BDHook();
}
