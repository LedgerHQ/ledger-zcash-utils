#import <React/RCTBridgeModule.h>

@interface RCT_EXTERN_MODULE(ZcashFfiModule, NSObject)

RCT_EXTERN_METHOD(deriveOrchardAddress:(NSString *)ufvk
                  resolver:(RCTPromiseResolveBlock)resolve
                  rejecter:(RCTPromiseRejectBlock)reject)

RCT_EXTERN_METHOD(chainTip:(NSString *)grpcUrl
                  resolver:(RCTPromiseResolveBlock)resolve
                  rejecter:(RCTPromiseRejectBlock)reject)

RCT_EXTERN_METHOD(findBlockHeight:(NSString *)grpcUrl
                  timestamp:(double)timestamp
                  resolver:(RCTPromiseResolveBlock)resolve
                  rejecter:(RCTPromiseRejectBlock)reject)

RCT_EXTERN_METHOD(transactionDetails:(NSString *)grpcUrl
                  requestsJson:(NSString *)requestsJson
                  network:(nullable NSString *)network
                  ufvk:(nullable NSString *)ufvk
                  resolver:(RCTPromiseResolveBlock)resolve
                  rejecter:(RCTPromiseRejectBlock)reject)

RCT_EXTERN_METHOD(syncStart:(NSString *)paramsJson
                  resolver:(RCTPromiseResolveBlock)resolve
                  rejecter:(RCTPromiseRejectBlock)reject)

RCT_EXTERN_METHOD(syncFinish:(NSString *)handle
                  resolver:(RCTPromiseResolveBlock)resolve
                  rejecter:(RCTPromiseRejectBlock)reject)

RCT_EXTERN_METHOD(syncCancel:(NSString *)handle)

RCT_EXTERN_METHOD(syncFree:(NSString *)handle)

@end
