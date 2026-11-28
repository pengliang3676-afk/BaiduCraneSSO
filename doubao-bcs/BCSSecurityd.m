#import <CoreFoundation/CoreFoundation.h>
#import <Security/Security.h>
#import <dlfcn.h>
#import <glob.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/nlist.h>
#import <os/log.h>
#import <pthread.h>
#import <stdarg.h>
#import <stdint.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <unistd.h>

#define BCS_VERSION "2.6.5"
#define BCS_TARGET_GROUP CFSTR("B83JBVZ6M5.com.baidu.shareLoginAccount")

static CFStringRef const kBCSSharedKeychain =
    CFSTR("B83JBVZ6M5.com.baidu.BaiduMobile.keychain.baidumobile");
static CFStringRef const kBCSLiteKeychain =
    CFSTR("B83JBVZ6M5.com.baidu.BaiduMobileInfo.keychain.baidumobile");
static CFStringRef const kBCSLiteKeychainShort =
    CFSTR("B83JBVZ6M5.com.baidu.BaiduMobileInfo.keychain.baidu");
static CFStringRef const kBCSSharedAppGroup =
    CFSTR("group.com.baidu.BaiduMobile.shareLoginAccount");
static CFStringRef const kBCSLiteAppGroup =
    CFSTR("group.com.baidu.BaiduMobileInfo.shareLoginAccount");

static pthread_mutex_t gBCSLock = PTHREAD_MUTEX_INITIALIZER;
static int gBCSHookAPIAttempted = 0;
static void *gBCSHookedImage = NULL;
static int gBCSIgnoreHooked = 0;
static int gBCSUpdateHooked = 0;
static int gBCSDictionaryHooked = 0;
static unsigned int gBCSIgnoreCalls = 0;
static unsigned int gBCSUpdateCalls = 0;
static unsigned int gBCSDictionaryCalls = 0;

typedef void (*BCSMSHookFunction_t)(void *target, void *replacement, void **original);
static BCSMSHookFunction_t gBCSMSHookFunction = NULL;

typedef CFTypeRef (*BCSSecTaskCopyValue_t)(void *task, CFStringRef entitlement, CFErrorRef *error);
typedef CFDictionaryRef (*BCSSecTaskCopyValues_t)(void *task, CFArrayRef entitlements, CFErrorRef *error);
static BCSSecTaskCopyValue_t gBCSOriginalValue = NULL;
static BCSSecTaskCopyValues_t gBCSOriginalValues = NULL;

static void BCSLog(const char *format, ...) {
    char message[1024];
    va_list args;
    va_start(args, format);
    vsnprintf(message, sizeof(message), format, args);
    va_end(args);
    os_log(OS_LOG_DEFAULT, "BCS %{public}s", message);

    FILE *file = fopen("/var/tmp/bcs-securityd.log", "a");
    if (file) {
        fprintf(file, "pid=%d %s\n", getpid(), message);
        fclose(file);
    }

    file = fopen("/var/tmp/bcs-securityd.state", "w");
    if (file) {
        fprintf(file, "pid=%d version=%s\n", getpid(), BCS_VERSION);
        fclose(file);
    }
}

static int BCSStringEqual(CFTypeRef value, CFStringRef expected) {
    return value && CFGetTypeID(value) == CFStringGetTypeID() &&
           CFStringCompare((CFStringRef)value, expected, 0) == kCFCompareEqualTo;
}

static int BCSArrayContains(CFArrayRef array, CFStringRef expected) {
    if (!array || CFGetTypeID(array) != CFArrayGetTypeID()) return 0;
    CFIndex count = CFArrayGetCount(array);
    for (CFIndex index = 0; index < count; index++) {
        if (BCSStringEqual(CFArrayGetValueAtIndex(array, index), expected)) return 1;
    }
    return 0;
}

static void BCSAppendUnique(CFMutableArrayRef array, CFStringRef value) {
    if (!BCSArrayContains(array, value)) CFArrayAppendValue(array, value);
}

/* Returns a retained replacement only when the entitlement belongs to Baidu Lite. */
static CFTypeRef BCSReplacementForGroups(CFStringRef entitlement, CFTypeRef original) {
    if (!original || CFGetTypeID(original) != CFArrayGetTypeID()) return NULL;

    int keychain = CFStringCompare(entitlement, CFSTR("keychain-access-groups"), 0) == kCFCompareEqualTo;
    int appGroups = CFStringCompare(entitlement, CFSTR("com.apple.security.application-groups"), 0) == kCFCompareEqualTo;
    if (!keychain && !appGroups) return NULL;

    CFArrayRef array = (CFArrayRef)original;
    if (keychain) {
        if (!BCSArrayContains(array, kBCSLiteKeychain) &&
            !BCSArrayContains(array, kBCSLiteKeychainShort)) return NULL;
    } else if (!BCSArrayContains(array, kBCSLiteAppGroup)) {
        return NULL;
    }

    CFMutableArrayRef updated = CFArrayCreateMutableCopy(kCFAllocatorDefault, 0, array);
    if (!updated) return NULL;
    if (keychain) {
        BCSAppendUnique(updated, BCS_TARGET_GROUP);
        BCSAppendUnique(updated, kBCSSharedKeychain);
    } else {
        BCSAppendUnique(updated, kBCSSharedAppGroup);
    }
    return updated;
}

static CFTypeRef BCSSecTaskCopyValueForEntitlement(void *task, CFStringRef entitlement, CFErrorRef *error) {
    CFTypeRef original = gBCSOriginalValue ? gBCSOriginalValue(task, entitlement, error) : NULL;
    CFTypeRef replacement = BCSReplacementForGroups(entitlement, original);
    if (replacement) {
        if (original) CFRelease(original);
        return replacement;
    }
    return original;
}

static CFDictionaryRef BCSSecTaskCopyValuesForEntitlements(void *task, CFArrayRef entitlements, CFErrorRef *error) {
    CFDictionaryRef original = gBCSOriginalValues ? gBCSOriginalValues(task, entitlements, error) : NULL;
    if (!original || CFGetTypeID(original) != CFDictionaryGetTypeID()) return original;

    CFMutableDictionaryRef updated = NULL;
    CFStringRef keys[] = {CFSTR("keychain-access-groups"), CFSTR("com.apple.security.application-groups")};
    for (size_t index = 0; index < sizeof(keys) / sizeof(keys[0]); index++) {
        CFTypeRef value = CFDictionaryGetValue(original, keys[index]);
        CFTypeRef replacement = BCSReplacementForGroups(keys[index], value);
        if (!replacement) continue;
        if (!updated) {
            updated = CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, original);
            if (!updated) {
                CFRelease(replacement);
                break;
            }
        }
        CFDictionarySetValue(updated, keys[index], replacement);
        CFRelease(replacement);
    }

    if (updated) {
        CFRelease(original);
        return updated;
    }
    return original;
}

static void BCSTryLoadLibrary(const char *path) {
    if (gBCSMSHookFunction || !path || access(path, R_OK) != 0) return;
    void *handle = dlopen(path, RTLD_NOW | RTLD_GLOBAL);
    if (!handle) return;
    gBCSMSHookFunction = (BCSMSHookFunction_t)dlsym(handle, "MSHookFunction");
}

static void BCSLoadHookAPI(void) {
    pthread_mutex_lock(&gBCSLock);
    if (gBCSHookAPIAttempted) {
        pthread_mutex_unlock(&gBCSLock);
        return;
    }
    gBCSHookAPIAttempted = 1;

    gBCSMSHookFunction = (BCSMSHookFunction_t)dlsym(RTLD_DEFAULT, "MSHookFunction");
    const char *fixed[] = {
        "/usr/lib/libhooker.dylib",
        "/usr/lib/libsubstrate.dylib",
        "/usr/lib/libellekit.dylib",
        "/Library/Frameworks/ElleKit.framework/ElleKit",
        "/var/jb/usr/lib/libhooker.dylib",
        "/var/jb/usr/lib/libsubstrate.dylib",
        "/var/jb/usr/lib/libellekit.dylib",
        "/var/jb/Library/Frameworks/ElleKit.framework/ElleKit",
    };
    for (size_t index = 0; index < sizeof(fixed) / sizeof(fixed[0]); index++) {
        BCSTryLoadLibrary(fixed[index]);
    }

    const char *patterns[] = {
        "/var/containers/Bundle/Application/.jbroot-*/usr/lib/libhooker.dylib",
        "/var/containers/Bundle/Application/.jbroot-*/usr/lib/libsubstrate.dylib",
        "/var/containers/Bundle/Application/.jbroot-*/usr/lib/libellekit.dylib",
        "/var/containers/Bundle/Application/.jbroot-*/Library/Frameworks/ElleKit.framework/ElleKit",
    };
    for (size_t index = 0; index < sizeof(patterns) / sizeof(patterns[0]) && !gBCSMSHookFunction; index++) {
        glob_t matches;
        memset(&matches, 0, sizeof(matches));
        if (glob(patterns[index], 0, NULL, &matches) == 0) {
            for (size_t item = 0; item < matches.gl_pathc && !gBCSMSHookFunction; item++) {
                BCSTryLoadLibrary(matches.gl_pathv[item]);
            }
        }
        globfree(&matches);
    }
    BCSLog("hook-api=%s", gBCSMSHookFunction ? "ready" : "missing");
    pthread_mutex_unlock(&gBCSLock);
}

static void *BCSFindSymbolInImage(const struct mach_header *header, const char *wanted) {
    if (!header || !wanted || header->magic != MH_MAGIC_64) return NULL;
    const struct mach_header_64 *header64 = (const struct mach_header_64 *)header;
    const struct segment_command_64 *textSegment = NULL;
    const struct segment_command_64 *linkeditSegment = NULL;
    struct symtab_command *symbolCommand = NULL;

    const uint8_t *cursor = (const uint8_t *)header64 + sizeof(struct mach_header_64);
    for (uint32_t index = 0; index < header64->ncmds; index++) {
        const struct load_command *command = (const struct load_command *)cursor;
        if (command->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *segment = (const struct segment_command_64 *)cursor;
            if (strcmp(segment->segname, SEG_TEXT) == 0) textSegment = segment;
            if (strcmp(segment->segname, SEG_LINKEDIT) == 0) linkeditSegment = segment;
        } else if (command->cmd == LC_SYMTAB) {
            symbolCommand = (struct symtab_command *)cursor;
        }
        cursor += command->cmdsize;
    }
    if (!textSegment || !linkeditSegment || !symbolCommand) return NULL;

    intptr_t slide = (intptr_t)header - (intptr_t)textSegment->vmaddr;
    uintptr_t linkedit = (uintptr_t)linkeditSegment->vmaddr + slide - linkeditSegment->fileoff;
    struct nlist_64 *symbols = (struct nlist_64 *)(linkedit + symbolCommand->symoff);
    const char *strings = (const char *)(linkedit + symbolCommand->stroff);

    char plain[256];
    char underscored[256];
    snprintf(plain, sizeof(plain), "%s", wanted);
    snprintf(underscored, sizeof(underscored), "_%s", wanted[0] == '_' ? wanted + 1 : wanted);
    for (uint32_t index = 0; index < symbolCommand->nsyms; index++) {
        uint32_t stringIndex = symbols[index].n_un.n_strx;
        if (stringIndex == 0 || stringIndex >= symbolCommand->strsize) continue;
        const char *name = strings + stringIndex;
        if (strcmp(name, plain) == 0 || strcmp(name, underscored) == 0) {
            return (void *)(symbols[index].n_value + slide);
        }
    }
    return NULL;
}

typedef CFArrayRef (*BCSGetIgnoredGroups_t)(void);
typedef CFStringRef (*BCSCreateUpdatedGroup_t)(CFStringRef group, CFTypeRef context1, CFTypeRef context2);
static BCSGetIgnoredGroups_t gBCSOriginalIgnored = NULL;
static BCSCreateUpdatedGroup_t gBCSOriginalUpdated = NULL;
static int gBCSIgnoreEventLogged = 0;
static int gBCSPreserveEventLogged = 0;

static CFArrayRef BCSGetIgnoredGroups(void) {
    gBCSIgnoreCalls++;
    if (gBCSIgnoreCalls <= 12) BCSLog("crane-ignore-call=%u", gBCSIgnoreCalls);
    CFArrayRef original = gBCSOriginalIgnored ? gBCSOriginalIgnored() : NULL;
    CFMutableArrayRef result = NULL;
    if (original && CFGetTypeID(original) == CFArrayGetTypeID()) {
        result = CFArrayCreateMutableCopy(kCFAllocatorDefault, 0, original);
    } else {
        result = CFArrayCreateMutable(kCFAllocatorDefault, 0, &kCFTypeArrayCallBacks);
    }
    if (result) BCSAppendUnique(result, BCS_TARGET_GROUP);
    if (!gBCSIgnoreEventLogged) {
        gBCSIgnoreEventLogged = 1;
        BCSLog("crane-ignore-target result=%d", result != NULL);
    }
    return result;
}

static CFStringRef BCSCreateUpdatedGroup(CFStringRef group, CFTypeRef context1, CFTypeRef context2) {
    gBCSUpdateCalls++;
    int isTarget = BCSStringEqual(group, BCS_TARGET_GROUP);
    if (gBCSUpdateCalls <= 12) BCSLog("crane-update-call=%u target=%d", gBCSUpdateCalls, isTarget);
    if (isTarget) {
        if (!gBCSPreserveEventLogged) {
            gBCSPreserveEventLogged = 1;
            BCSLog("crane-preserve-target");
        }
        /* The original function follows the Create Rule; preserve its +1 result. */
        return group ? CFStringCreateCopy(kCFAllocatorDefault, group) : NULL;
    }
    if (gBCSOriginalUpdated) return gBCSOriginalUpdated(group, context1, context2);
    return group ? CFStringCreateCopy(kCFAllocatorDefault, group) : NULL;
}

typedef CFDictionaryRef (*BCSCraneDictionary_t)(CFDictionaryRef dictionary, CFStringRef containerID);
static BCSCraneDictionary_t gBCSOriginalCraneDictionary = NULL;
static int gBCSDictionaryEventLogged = 0;

/* 0 = not the target, 1 = system target group, 2 = Crane-isolated target group. */
static int BCSTargetGroupState(CFDictionaryRef dictionary) {
    if (!dictionary || CFGetTypeID(dictionary) != CFDictionaryGetTypeID()) return 0;
    CFTypeRef value = CFDictionaryGetValue(dictionary, kSecAttrAccessGroup);
    if (!value || CFGetTypeID(value) != CFStringGetTypeID()) return 0;
    if (BCSStringEqual(value, BCS_TARGET_GROUP)) return 1;
    return CFStringHasPrefix((CFStringRef)value,
        CFSTR("B83JBVZ6M5.com.baidu.shareLoginAccount.c_r_a_n_e.")) ? 2 : 0;
}

static CFDictionaryRef BCSCraneDictionaryForAppDictionary(CFDictionaryRef dictionary, CFStringRef containerID) {
    gBCSDictionaryCalls++;
    int before = BCSTargetGroupState(dictionary);
    CFDictionaryRef result = gBCSOriginalCraneDictionary
        ? gBCSOriginalCraneDictionary(dictionary, containerID)
        : (dictionary ? CFDictionaryCreateCopy(kCFAllocatorDefault, dictionary) : NULL);
    int after = BCSTargetGroupState(result);
    int restored = 0;
    if (after == 2) {
        CFMutableDictionaryRef updated = CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, result);
        if (updated) {
            CFDictionarySetValue(updated, kSecAttrAccessGroup, BCS_TARGET_GROUP);
            CFRelease(result);
            result = updated;
            after = 1;
            restored = 1;
        }
    }
    if (gBCSDictionaryCalls <= 12) {
        BCSLog("crane-dictionary-call=%u before=%d after=%d restored=%d",
               gBCSDictionaryCalls, before, after, restored);
    }
    if ((before || after) && !gBCSDictionaryEventLogged) {
        gBCSDictionaryEventLogged = 1;
        BCSLog("crane-dictionary-target before=%d after=%d restored=%d", before, after, restored);
    }
    return result;
}

static void BCSHookCraneImage(const struct mach_header *header, const char *path) {
    pthread_mutex_lock(&gBCSLock);
    if (gBCSHookedImage == header) {
        pthread_mutex_unlock(&gBCSLock);
        return;
    }
    gBCSHookedImage = (void *)header;
    pthread_mutex_unlock(&gBCSLock);

    BCSLoadHookAPI();
    if (!gBCSMSHookFunction) {
        BCSLog("crane-hook-skipped=no-api");
        return;
    }

    void *ignore = BCSFindSymbolInImage(header, "getSecurityAccessGroupsToIgnore");
    void *update = BCSFindSymbolInImage(header, "createUpdatedAccessGroup");
    void *dictionary = BCSFindSymbolInImage(header, "craneDictionaryForAppDictionary");
    if (!ignore) ignore = dlsym(RTLD_DEFAULT, "getSecurityAccessGroupsToIgnore");
    if (!update) update = dlsym(RTLD_DEFAULT, "createUpdatedAccessGroup");
    if (!dictionary) dictionary = dlsym(RTLD_DEFAULT, "craneDictionaryForAppDictionary");

    if (ignore && !gBCSIgnoreHooked) {
        gBCSMSHookFunction(ignore, (void *)BCSGetIgnoredGroups, (void **)&gBCSOriginalIgnored);
        gBCSIgnoreHooked = 1;
    }
    if (update && !gBCSUpdateHooked) {
        gBCSMSHookFunction(update, (void *)BCSCreateUpdatedGroup, (void **)&gBCSOriginalUpdated);
        gBCSUpdateHooked = 1;
    }
    if (dictionary && !gBCSDictionaryHooked) {
        gBCSMSHookFunction(dictionary, (void *)BCSCraneDictionaryForAppDictionary,
                           (void **)&gBCSOriginalCraneDictionary);
        gBCSDictionaryHooked = 1;
    }
    BCSLog("crane-hooks ignore=%s update=%s dictionary=%s installed=%d/%d/%d originals=%d/%d/%d",
           ignore ? "found" : "missing", update ? "found" : "missing",
           dictionary ? "found" : "missing", gBCSIgnoreHooked, gBCSUpdateHooked,
           gBCSDictionaryHooked, gBCSOriginalIgnored != NULL, gBCSOriginalUpdated != NULL,
           gBCSOriginalCraneDictionary != NULL);
}

static void BCSImageAdded(const struct mach_header *header, intptr_t slide) {
    (void)slide;
    const char *path = _dyld_get_image_name(0);
    uint32_t count = _dyld_image_count();
    for (uint32_t index = 0; index < count; index++) {
        if (_dyld_get_image_header(index) == header) {
            path = _dyld_get_image_name(index);
            break;
        }
    }
    if (path && strstr(path, "CraneSupport.dylib")) {
        BCSLog("crane-image-loaded");
        BCSHookCraneImage(header, path);
    }
}

static void BCSInstallEntitlementHooks(void) {
    BCSLoadHookAPI();
    if (!gBCSMSHookFunction) return;

    void *security = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_NOW | RTLD_NOLOAD);
    if (!security) security = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_NOW);
    if (!security) {
        BCSLog("entitlement-hooks=security-missing");
        return;
    }

    void *value = dlsym(security, "SecTaskCopyValueForEntitlement");
    void *values = dlsym(security, "SecTaskCopyValuesForEntitlements");
    if (value) {
        gBCSMSHookFunction(value, (void *)BCSSecTaskCopyValueForEntitlement, (void **)&gBCSOriginalValue);
    }
    if (values) {
        gBCSMSHookFunction(values, (void *)BCSSecTaskCopyValuesForEntitlements, (void **)&gBCSOriginalValues);
    }
    BCSLog("entitlement-hooks value=%s values=%s", value ? "installed" : "missing",
           values ? "installed" : "missing");
}

__attribute__((constructor)) static void BCSInitialize(void) {
    const char *process = getprogname();
    if (!process || strcmp(process, "securityd") != 0) {
        os_log(OS_LOG_DEFAULT, "BCS skip=not-securityd process=%{public}s", process ? process : "unknown");
        return;
    }
    BCSLog("init %s securityd", BCS_VERSION);
    BCSInstallEntitlementHooks();
    _dyld_register_func_for_add_image(BCSImageAdded);
    BCSLog("ready %s", BCS_VERSION);
}
