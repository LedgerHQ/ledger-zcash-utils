#import <React/RCTBridgeModule.h>

@interface RCT_EXTERN_MODULE(ZcashFfiModule, NSObject)

RCT_EXTERN_METHOD(deriveOrchardAddress:(NSString *)ufvk
                  resolver:(RCTPromiseResolveBlock)resolve
                  rejecter:(RCTPromiseRejectBlock)reject)

RCT_EXTERN_METHOD(chainTip:(NSString *)grpcUrl
                  resolver:(RCTPromiseResolveBlock)resolve
                  rejecter:(RCTPromiseRejectBlock)reject)

@end
