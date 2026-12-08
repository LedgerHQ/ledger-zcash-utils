import Foundation

// Stand-in for the React module, just enough for ios/ZcashFfiModule.swift to compile
// and run on a Mac. The real types are React Native's own.
public typealias RCTPromiseResolveBlock = (Any?) -> Void
public typealias RCTPromiseRejectBlock = (String?, String?, Error?) -> Void

@objc public protocol RCTBridgeModule: NSObjectProtocol {
  static func moduleName() -> String!
  static func requiresMainQueueSetup() -> Bool
  var methodQueue: DispatchQueue { get }
}

@objc public protocol RCTInvalidating: NSObjectProtocol {
  func invalidate()
}
