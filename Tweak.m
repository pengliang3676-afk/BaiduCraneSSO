#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <CoreImage/CoreImage.h>
#import <Photos/Photos.h>
#import <os/log.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <mach-o/dyld.h>
#import <unistd.h>
#import <sys/stat.h>
#import <errno.h>
#import <notify.h>

static os_log_t BDLog;

static void BDNote(NSString *msg) {
    if (!BDLog) {
        BDLog = os_log_create("com.codex.baiducranesso", "qr");
    }
    os_log(BDLog, "%{public}@", msg);
    NSLog(@"[BaiduCraneSSO] %@", msg);
    NSString *line = [NSString stringWithFormat:@"%@\n", msg];
    const char *paths[] = {
        "/var/mobile/Media/Downloads/BaiduCraneInject/runtime.txt",
        "/var/jb/tmp/baiducranesso.log",
        "/var/tmp/baiducranesso.log",
        "/tmp/baiducranesso.log",
        NULL
    };
    mkdir("/var/mobile/Media/Downloads/BaiduCraneInject", 0755);
    for (int i = 0; paths[i]; i++) {
        FILE *fp = fopen(paths[i], "a");
        if (!fp) {
            continue;
        }
        fputs(line.UTF8String, fp);
        fclose(fp);
    }
}

static NSArray<NSString *> *BDPNGPaths(void) {
    return @[
        @"/var/mobile/Media/Downloads/BaiduCraneInject/pending-qr.png",
        @"/var/tmp/baiducranesso-pending-qr.png",
        @"/var/jb/tmp/baiducranesso-pending-qr.png"
    ];
}

static BOOL BDWritePNG(NSData *data) {
    BOOL ok = NO;
    for (NSString *path in BDPNGPaths()) {
        mkdir(path.stringByDeletingLastPathComponent.UTF8String, 0755);
        if ([data writeToFile:path atomically:YES]) {
            chmod(path.UTF8String, 0666);
            ok = YES;
        }
    }
    BDNote([NSString stringWithFormat:@"png write %@ errno=%d bytes=%lu",
            ok ? @"ok" : @"fail", errno, (unsigned long)data.length]);
    return ok;
}

static NSData *BDReadPNG(void) {
    for (NSString *path in BDPNGPaths()) {
        NSData *data = [NSData dataWithContentsOfFile:path];
        if (data.length > 32) {
            return data;
        }
    }
    return nil;
}

static void BDDeletePNG(void) {
    for (NSString *path in BDPNGPaths()) {
        unlink(path.UTF8String);
    }
}

static BOOL BDLooksLikeCredential(NSString *text) {
    NSString *lower = text.lowercaseString;
    NSArray *keys = @[@"bduss", @"stoken", @"ptoken", @"password", @"passwd", @"access_token", @"refresh_token"];
    for (NSString *key in keys) {
        if ([lower containsString:key]) {
            return YES;
        }
    }
    return NO;
}

static BOOL BDLooksLikeLoginQR(NSString *text) {
    if (text.length < 8 || text.length > 4096 || BDLooksLikeCredential(text)) {
        return NO;
    }
    NSString *lower = text.lowercaseString;
    BOOL baidu = [lower containsString:@"baidu"] || [lower containsString:@"baidubox"] || [lower containsString:@"bdbox"];
    BOOL mark = [lower containsString:@"qr"] || [lower containsString:@"sign="];
    return baidu && mark;
}

static NSString *BDDecodeQR(UIImage *image) {
    if (!image.CGImage && !image.CIImage) {
        return nil;
    }
    CIImage *ci = image.CIImage ?: [CIImage imageWithCGImage:image.CGImage];
    if (!ci) {
        return nil;
    }
    CIDetector *detector = [CIDetector detectorOfType:CIDetectorTypeQRCode
                                              context:nil
                                              options:@{CIDetectorAccuracy: CIDetectorAccuracyHigh}];
    for (CIFeature *feature in [detector featuresInImage:ci]) {
        if ([feature isKindOfClass:[CIQRCodeFeature class]]) {
            NSString *text = ((CIQRCodeFeature *)feature).messageString;
            if (text.length > 0) {
                return text;
            }
        }
    }
    return nil;
}

static void BDWalkViews(UIView *view, void (^block)(UIView *item)) {
    if (!view) {
        return;
    }
    block(view);
    for (UIView *sub in view.subviews) {
        BDWalkViews(sub, block);
    }
}

static void BDWalkControllers(UIViewController *vc, void (^block)(UIViewController *item)) {
    if (!vc) {
        return;
    }
    block(vc);
    for (UIViewController *child in vc.childViewControllers) {
        BDWalkControllers(child, block);
    }
    if (vc.presentedViewController) {
        BDWalkControllers(vc.presentedViewController, block);
    }
}

static UIViewController *BDRootVC(void) {
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        if (![scene isKindOfClass:[UIWindowScene class]]) {
            continue;
        }
        for (UIWindow *window in ((UIWindowScene *)scene).windows) {
            if (window.rootViewController) {
                return window.rootViewController;
            }
        }
    }
    return nil;
}

static void BDEachVC(void (^block)(UIViewController *item)) {
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        if (![scene isKindOfClass:[UIWindowScene class]]) {
            continue;
        }
        for (UIWindow *window in ((UIWindowScene *)scene).windows) {
            BDWalkControllers(window.rootViewController, block);
        }
    }
}

static BOOL BDIsLoginQRController(UIViewController *vc) {
    NSString *name = NSStringFromClass(vc.class);
    return [name containsString:@"QRCodeLogin"] || [name containsString:@"QrLogin"]
        || [name containsString:@"Login"] || [name containsString:@"PASS"]
        || [name containsString:@"Account"];
}

static BOOL BDViewHasLoginPrompt(UIView *view) {
    __block BOOL found = NO;
    BDWalkViews(view, ^(UIView *item) {
        if (found || ![item isKindOfClass:[UILabel class]]) {
            return;
        }
        NSString *text = ((UILabel *)item).text;
        if ([text containsString:@"扫码登录"] || [text containsString:@"体验完整功能"]
            || [text containsString:@"旧设备"] || [text containsString:@"百度APP"]) {
            found = YES;
        }
    });
    return found;
}

static UIImage *BDQRImageInController(UIViewController *vc) {
    __block UIImage *best = nil;
    __block CGFloat bestArea = 0;
    BDWalkViews(vc.view, ^(UIView *item) {
        if (![item isKindOfClass:[UIImageView class]]) {
            return;
        }
        UIImage *image = ((UIImageView *)item).image;
        CGFloat area = item.bounds.size.width * item.bounds.size.height;
        if (!image || area < 80 * 80 || area <= bestArea) {
            return;
        }
        best = image;
        bestArea = area;
    });
    if (best && BDDecodeQR(best)) {
        return best;
    }
    if (vc.view.bounds.size.width < 40 || vc.view.bounds.size.height < 40) {
        return best;
    }
    UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc] initWithSize:vc.view.bounds.size];
    for (NSNumber *update in @[@NO, @YES]) {
        UIImage *shot = [renderer imageWithActions:^(UIGraphicsImageRendererContext *context) {
            (void)context;
            [vc.view drawViewHierarchyInRect:vc.view.bounds afterScreenUpdates:update.boolValue];
        }];
        if (BDDecodeQR(shot)) {
            return shot;
        }
    }
    return nil;
}

static UIBackgroundTaskIdentifier BDBgTask;
static BOOL BDBgOn;

static void BDHoldBackground(void) {
    if (BDBgOn) {
        return;
    }
    BDBgOn = YES;
    BDBgTask = [UIApplication.sharedApplication beginBackgroundTaskWithExpirationHandler:^{
        UIBackgroundTaskIdentifier task = BDBgTask;
        BDBgOn = NO;
        [UIApplication.sharedApplication endBackgroundTask:task];
    }];
    BDNote(@"background hold for login poll");
}

static void BDSignalOfficial(void) {
    notify_post("com.codex.baiducranesso.qr");
}

static void BDOpenOfficialScanner(void) {
    NSURL *url = [NSURL URLWithString:@"baiduboxapp://"];
    [UIApplication.sharedApplication openURL:url options:@{} completionHandler:^(BOOL success) {
        BDNote(success ? @"opened official app" : @"open official app failed");
    }];
}

static int BDLiteState = 0;
static NSUInteger BDLiteHash = 0;

static void BDFinishHandoff(BOOL opened) {
    if (opened) {
        BDLiteState = 2;
        BDHoldBackground();
        BDOpenOfficialScanner();
    } else {
        BDLiteState = 0;
    }
}

static void BDHandoffImage(UIImage *image) {
    NSString *text = BDDecodeQR(image);
    if (text.length == 0) {
        BDNote(@"qr decode failed");
        return;
    }
    if (BDLooksLikeCredential(text)) {
        BDNote(@"qr rejected");
        BDLiteState = 2;
        return;
    }
    NSData *png = UIImagePNGRepresentation(image);
    if (png.length < 32) {
        BDNote(@"qr encode failed");
        return;
    }
    BDLiteHash = png.hash;
    BDLiteState = 1;
    BDNote([NSString stringWithFormat:@"qr captured len=%lu", (unsigned long)text.length]);
    if (BDWritePNG(png)) {
        BDSignalOfficial();
        BDFinishHandoff(YES);
        return;
    }
    void (^save)(void) = ^{
        [[PHPhotoLibrary sharedPhotoLibrary] performChanges:^{
            [PHAssetChangeRequest creationRequestForAssetFromImage:image];
        } completionHandler:^(BOOL success, NSError *error) {
            dispatch_async(dispatch_get_main_queue(), ^{
                BDNote([NSString stringWithFormat:@"album save %@ code=%ld", success ? @"ok" : @"fail", (long)error.code]);
                if (success) {
                    BDSignalOfficial();
                }
                BDFinishHandoff(success);
            });
        }];
    };
    if (@available(iOS 14.0, *)) {
        [PHPhotoLibrary requestAuthorizationForAccessLevel:PHAccessLevelAddOnly handler:^(PHAuthorizationStatus status) {
            dispatch_async(dispatch_get_main_queue(), ^{
                if (status == PHAuthorizationStatusAuthorized || status == PHAuthorizationStatusLimited) {
                    save();
                } else {
                    BDNote([NSString stringWithFormat:@"album auth %ld", (long)status]);
                    BDFinishHandoff(NO);
                }
            });
        }];
    }
}

static NSString *BDLastSurface;

static void BDLiteTick(void) {
    __block UIViewController *qrVC = nil;
    __block UIViewController *presented = nil;
    BDEachVC(^(UIViewController *item) {
        if (!item.isViewLoaded || !item.view.window) {
            return;
        }
        if (!qrVC && BDIsLoginQRController(item)) {
            qrVC = item;
        }
        if (item.presentingViewController && !item.presentedViewController) {
            presented = item;
        }
    });
    if (!qrVC && presented && BDViewHasLoginPrompt(presented.view)) {
        qrVC = presented;
    }
    if (!qrVC) {
        BDLiteState = 0;
        BDLiteHash = 0;
        return;
    }
    NSString *surface = NSStringFromClass(qrVC.class);
    if (![surface isEqualToString:BDLastSurface]) {
        BDLastSurface = [surface copy];
        BDNote([NSString stringWithFormat:@"login surface %@", surface]);
    }
    if (BDLiteState != 0) {
        return;
    }
    UIImage *image = BDQRImageInController(qrVC);
    if (!image) {
        return;
    }
    NSData *png = UIImagePNGRepresentation(image);
    if (png.hash != 0 && png.hash == BDLiteHash) {
        return;
    }
    BDHandoffImage(image);
}

static id BDShared(Class cls) {
    NSArray *names = @[@"sharedInstance", @"sharedService", @"sharedManager", @"defaultManager", @"shared"];
    for (NSString *name in names) {
        SEL sel = NSSelectorFromString(name);
        if (![cls respondsToSelector:sel]) {
            continue;
        }
        id obj = ((id (*)(id, SEL))objc_msgSend)(cls, sel);
        if (obj) {
            return obj;
        }
    }
    return nil;
}

static BOOL BDPreferredClassName(NSString *name) {
    return [name containsString:@"PASS"] || [name containsString:@"SAPI"] || [name containsString:@"Passport"];
}

static id BDSharedResponder(SEL sel, NSString **usedName) {
    unsigned int count = 0;
    Class *list = objc_copyClassList(&count);
    id preferred = nil;
    id fallback = nil;
    NSString *preferredName = nil;
    NSString *fallbackName = nil;
    for (unsigned int i = 0; i < count; i++) {
        Class cls = list[i];
        if (!class_getInstanceMethod(cls, sel)) {
            continue;
        }
        id obj = BDShared(cls);
        if (!obj) {
            continue;
        }
        NSString *name = NSStringFromClass(cls);
        if (BDPreferredClassName(name) && !preferred) {
            preferred = obj;
            preferredName = name;
        } else if (!fallback) {
            fallback = obj;
            fallbackName = name;
        }
    }
    free(list);
    if (preferred) {
        if (usedName) {
            *usedName = preferredName;
        }
        return preferred;
    }
    if (usedName) {
        *usedName = fallbackName;
    }
    return fallback;
}

static id BDVisibleResponder(SEL sel) {
    __block id found = nil;
    BDEachVC(^(UIViewController *item) {
        if (!found && item.view.window && [item respondsToSelector:sel]) {
            found = item;
        }
    });
    return found;
}

static NSUInteger BDConsumedHash = 0;

static int BDHandoffDone = 0;

static id BDPassportLoginTarget(NSString **usedName) {
    SEL sel = @selector(qrcodeLoginWithQRCodeText:successHandler:failureHandler:);
    unsigned int count = 0;
    Class *list = objc_copyClassList(&count);
    id found = nil;
    for (unsigned int i = 0; i < count && !found; i++) {
        Class cls = list[i];
        unsigned int methodCount = 0;
        Method *methods = class_copyMethodList(cls, &methodCount);
        BOOL owns = NO;
        for (unsigned int j = 0; j < methodCount; j++) {
            if (method_getName(methods[j]) == sel) {
                owns = YES;
                break;
            }
        }
        free(methods);
        if (!owns) {
            continue;
        }
        NSString *name = NSStringFromClass(cls);
        if (![name containsString:@"PASS"] && ![name containsString:@"SAPI"]) {
            continue;
        }
        id obj = BDShared(cls);
        if (!obj) {
            continue;
        }
        found = obj;
        if (usedName) {
            *usedName = name;
        }
    }
    free(list);
    return found;
}

static BOOL BDSubmitQRText(NSString *text) {
    if (!BDLooksLikeLoginQR(text) || text.hash == BDConsumedHash) {
        if (BDLooksLikeCredential(text)) {
            BDNote(@"qr rejected");
        }
        return BDLooksLikeCredential(text);
    }
    NSString *name = nil;
    id target = BDPassportLoginTarget(&name);
    if (!target) {
        BDNote(@"official scan handler missing");
        return NO;
    }
    @try {
        void (^ok)(void) = ^{};
        void (^bad)(void) = ^{};
        ((void (*)(id, SEL, id, id, id))objc_msgSend)(target, @selector(qrcodeLoginWithQRCodeText:successHandler:failureHandler:), text, ok, bad);
    } @catch (NSException *exception) {
        BDNote([NSString stringWithFormat:@"scan exception %@", exception.name]);
        return NO;
    }
    BDConsumedHash = text.hash;
    BDHandoffDone = 1;
    BDNote([NSString stringWithFormat:@"official scanned via %@ len=%lu", name, (unsigned long)text.length]);
    return YES;
}

static void BDConsumeImage(UIImage *image, BOOL strict, void (^done)(BOOL used)) {
    NSString *text = BDDecodeQR(image);
    if (text.length == 0) {
        BDNote(@"official decode failed");
        done(NO);
        return;
    }
    if (!BDLooksLikeLoginQR(text)) {
        BDNote([NSString stringWithFormat:@"qr skipped len=%lu", (unsigned long)text.length]);
        done(NO);
        return;
    }
    (void)strict;
    BOOL used = BDSubmitQRText(text);
    done(used);
}

static int BDBoxBusy = 0;
static CFAbsoluteTime BDAlbumUntil = 0;
static NSUInteger BDSkippedAsset = 0;

static void BDArmAlbum(void) {
    BDAlbumUntil = CFAbsoluteTimeGetCurrent() + 180;
}

static void BDConsumeAlbum(void) {
    if (@available(iOS 14.0, *)) {
        [PHPhotoLibrary requestAuthorizationForAccessLevel:PHAccessLevelReadWrite handler:^(PHAuthorizationStatus status) {
            if (status != PHAuthorizationStatusAuthorized && status != PHAuthorizationStatusLimited) {
                BDNote([NSString stringWithFormat:@"album read %ld", (long)status]);
                BDBoxBusy = 0;
                return;
            }
            PHFetchOptions *options = [PHFetchOptions new];
            options.sortDescriptors = @[[NSSortDescriptor sortDescriptorWithKey:@"creationDate" ascending:NO]];
            options.fetchLimit = 1;
            PHAsset *asset = [PHAsset fetchAssetsWithMediaType:PHAssetMediaTypeImage options:options].firstObject;
            if (!asset.creationDate || fabs(asset.creationDate.timeIntervalSinceNow) > 180) {
                BDBoxBusy = 0;
                return;
            }
            if (asset.localIdentifier.hash == BDSkippedAsset) {
                BDBoxBusy = 0;
                return;
            }
            PHImageRequestOptions *req = [PHImageRequestOptions new];
            req.networkAccessAllowed = YES;
            req.deliveryMode = PHImageRequestOptionsDeliveryModeHighQualityFormat;
            [[PHImageManager defaultManager] requestImageForAsset:asset
                                                        targetSize:PHImageManagerMaximumSize
                                                       contentMode:PHImageContentModeAspectFit
                                                           options:req
                                                     resultHandler:^(UIImage *result, NSDictionary *info) {
                if ([info[PHImageResultIsDegradedKey] boolValue]) {
                    return;
                }
                if (!result) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        BDBoxBusy = 0;
                    });
                    return;
                }
                dispatch_async(dispatch_get_main_queue(), ^{
                    BDConsumeImage(result, YES, ^(BOOL used) {
                        if (!used) {
                            BDSkippedAsset = asset.localIdentifier.hash;
                            BDBoxBusy = 0;
                            return;
                        }
                        [[PHPhotoLibrary sharedPhotoLibrary] performChanges:^{
                            [PHAssetChangeRequest deleteAssets:@[asset]];
                        } completionHandler:^(BOOL success, NSError *error) {
                            BDNote([NSString stringWithFormat:@"album delete %@ code=%ld", success ? @"ok" : @"fail", (long)error.code]);
                            BDBoxBusy = 0;
                        }];
                    });
                });
            }];
        }];
    } else {
        BDBoxBusy = 0;
    }
}

static void BDConsumeFile(void) {
    if (BDBoxBusy) {
        return;
    }
    NSData *png = BDReadPNG();
    if (png.length < 32) {
        return;
    }
    UIImage *image = [UIImage imageWithData:png];
    if (!image) {
        return;
    }
    BDBoxBusy = 1;
    BDConsumeImage(image, NO, ^(BOOL used) {
        if (used) {
            BDDeletePNG();
        }
        BDBoxBusy = 0;
    });
}

static void BDConsumePending(void) {
    if (BDReadPNG().length > 32) {
        BDConsumeFile();
        return;
    }
    if (CFAbsoluteTimeGetCurrent() > BDAlbumUntil || BDBoxBusy) {
        return;
    }
    BDBoxBusy = 1;
    BDConsumeAlbum();
}

static NSTimer *BDBoxTimer = nil;
static int BDBoxTries = 0;

static void BDBoxStop(void) {
    [BDBoxTimer invalidate];
    BDBoxTimer = nil;
    BDBoxTries = 0;
    BDAlbumUntil = 0;
}

static void BDBoxPulse(void) {
    if (BDHandoffDone) {
        BDNote(@"official scan done");
        BDBoxStop();
        return;
    }
    BDBoxTries++;
    if (BDBoxTries > 2) {
        BDNote(@"official wait ended");
        BDBoxStop();
        return;
    }
    BDConsumePending();
}

static void BDBoxArm(void) {
    BDHandoffDone = 0;
    BDArmAlbum();
    BDBoxTries = 0;
    [BDBoxTimer invalidate];
    BDNote(@"official scan armed");
    BDBoxPulse();
    BDBoxTimer = [NSTimer scheduledTimerWithTimeInterval:1.0 repeats:YES block:^(__unused NSTimer *timer) {
        BDBoxPulse();
    }];
}

static void BDNoteScannerURL(NSURL *url) {
    NSString *text = url.absoluteString.lowercaseString;
    if (![url.scheme isEqualToString:@"baiduboxapp"] || ![text containsString:@"scanner"]) {
        return;
    }
    dispatch_async(dispatch_get_main_queue(), ^{
        BDBoxArm();
    });
}

static BOOL BDClassOwns(Class cls, SEL sel) {
    unsigned int count = 0;
    Method *list = class_copyMethodList(cls, &count);
    BOOL owns = NO;
    for (unsigned int i = 0; i < count; i++) {
        if (method_getName(list[i]) == sel) {
            owns = YES;
            break;
        }
    }
    free(list);
    return owns;
}

static Class BDImplementor(Class cls, SEL sel) {
    while (cls) {
        if (BDClassOwns(cls, sel)) {
            return cls;
        }
        cls = class_getSuperclass(cls);
    }
    return Nil;
}

static BOOL (*BDOrigFinish)(id, SEL, UIApplication *, NSDictionary *);
static BOOL (*BDOrigOpen)(id, SEL, UIApplication *, NSURL *, NSDictionary *);
static UISceneConfiguration *(*BDOrigConfig)(id, SEL, UIApplication *, UISceneSession *, UISceneConnectionOptions *);

static BOOL BDDidFinish(id self, SEL cmd, UIApplication *app, NSDictionary *options) {
    BDNoteScannerURL(options[UIApplicationLaunchOptionsURLKey]);
    return BDOrigFinish ? BDOrigFinish(self, cmd, app, options) : YES;
}

static BOOL BDDidOpen(id self, SEL cmd, UIApplication *app, NSURL *url, NSDictionary *options) {
    BDNoteScannerURL(url);
    return BDOrigOpen ? BDOrigOpen(self, cmd, app, url, options) : YES;
}

static UISceneConfiguration *BDDidConfig(id self, SEL cmd, UIApplication *app, UISceneSession *session, UISceneConnectionOptions *options) {
    for (UIOpenURLContext *context in options.URLContexts) {
        BDNoteScannerURL(context.URL);
    }
    return BDOrigConfig ? BDOrigConfig(self, cmd, app, session, options) : nil;
}

static void BDHookOwned(Class cls, SEL sel, IMP imp, IMP *orig) {
    Class owner = BDImplementor(cls, sel);
    if (!owner || *orig) {
        return;
    }
    Method method = class_getInstanceMethod(owner, sel);
    *orig = method_setImplementation(method, imp);
}

static void BDHookIncoming(id delegate) {
    if (!delegate) {
        return;
    }
    Class cls = [delegate class];
    BDHookOwned(cls, @selector(application:didFinishLaunchingWithOptions:), (IMP)BDDidFinish, (IMP *)&BDOrigFinish);
    BDHookOwned(cls, @selector(application:openURL:options:), (IMP)BDDidOpen, (IMP *)&BDOrigOpen);
    BDHookOwned(cls, @selector(application:configurationForConnectingSceneSession:options:), (IMP)BDDidConfig, (IMP *)&BDOrigConfig);
}

static void (*BDOrigSetDelegate)(id, SEL, id);

static void BDSetDelegate(id self, SEL cmd, id delegate) {
    if (BDOrigSetDelegate) {
        BDOrigSetDelegate(self, cmd, delegate);
    }
    BDHookIncoming(delegate);
}

static void BDHookDelegateInstall(void) {
    Class cls = [UIApplication class];
    SEL sel = @selector(setDelegate:);
    Method method = class_getInstanceMethod(cls, sel);
    if (!method || BDOrigSetDelegate) {
        return;
    }
    BDOrigSetDelegate = (void (*)(id, SEL, id))method_setImplementation(method, (IMP)BDSetDelegate);
}

static void BDStartLite(void) {
    BDNote(@"lite qr watch 2.6.4");
    dispatch_async(dispatch_get_main_queue(), ^{
        BDLiteTick();
        NSTimer *timer = [NSTimer scheduledTimerWithTimeInterval:1.2 repeats:YES block:^(__unused NSTimer *t) {
            BDLiteTick();
        }];
        (void)timer;
    });
}

static void BDStartBox(void) {
    BDNote(@"official qr watch 2.6.4");
    static int token = 0;
    notify_register_dispatch("com.codex.baiducranesso.qr", &token, dispatch_get_main_queue(), ^(__unused int ignored) {
        BDBoxArm();
    });
    dispatch_async(dispatch_get_main_queue(), ^{
        [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidFinishLaunchingNotification
                                                          object:nil
                                                           queue:NSOperationQueue.mainQueue
                                                      usingBlock:^(__unused NSNotification *note) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                BDBoxArm();
            });
        }];
    });
}

static char *BDExe(char *buf, uint32_t size) {
    if (_NSGetExecutablePath(buf, &size) != 0) {
        buf[0] = '\0';
    }
    return buf;
}

__attribute__((constructor))
static void BDInit(void) {
    char exe[1024];
    BDExe(exe, sizeof(exe));
    if (strstr(exe, "securityd") || strstr(exe, "cranehelperd")) {
        BDNote(@"2.6.4 keychain share off");
        return;
    }
    if (strstr(exe, "BaiduLite")) {
        BDStartLite();
        return;
    }
    if (strstr(exe, "BaiduBox")) {
        BDStartBox();
    }
}
