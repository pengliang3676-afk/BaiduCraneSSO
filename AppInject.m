#import <Foundation/Foundation.h>

__attribute__((constructor))
static void BDAppInjectInit(void) {
    NSLog(@"[BaiduCraneSSO-app] 2.6.0 inert");
}
