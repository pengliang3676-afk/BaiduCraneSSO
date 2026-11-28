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
    }
    return 0;
}
