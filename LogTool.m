#import <Foundation/Foundation.h>
#import <os/log.h>
#import <stdio.h>

int main(int argc, char **argv) {
    @autoreleasepool {
        const char *msg = (argc > 1 && argv[1]) ? argv[1] : "empty";
        os_log_t log = os_log_create("com.codex.baiducranesso", "postinst");
        os_log(log, "note %{public}s", msg);
        NSLog(@"[BaiduCraneSSO-postinst] %s", msg);
        fprintf(stderr, "%s\n", msg);
        NSString *line = [NSString stringWithFormat:@"%s\n", msg];
        NSArray *paths = @[
            @"/var/mobile/Media/Downloads/BaiduCraneInject/postinst.txt",
            @"/var/jb/tmp/baiducranesso-postinst.txt",
            @"/tmp/baiducranesso-postinst.txt"
        ];
        NSFileManager *fm = [NSFileManager defaultManager];
        for (NSString *path in paths) {
            [fm createDirectoryAtPath:[path stringByDeletingLastPathComponent] withIntermediateDirectories:YES attributes:nil error:nil];
            if (![fm fileExistsAtPath:path]) {
                [line writeToFile:path atomically:NO encoding:NSUTF8StringEncoding error:nil];
                continue;
            }
            NSFileHandle *handle = [NSFileHandle fileHandleForWritingAtPath:path];
            if (!handle) {
                continue;
            }
            @try {
                [handle seekToEndOfFile];
                [handle writeData:[line dataUsingEncoding:NSUTF8StringEncoding]];
            } @catch (__unused NSException *exception) {
            }
            [handle closeFile];
        }
    }
    return 0;
}
