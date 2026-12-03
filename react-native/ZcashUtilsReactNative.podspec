# React Native bridge to the prebuilt Zcash engine and the XCFramework it wraps.
# The pod must not be named ZcashFfiMobile: under use_frameworks! that would
# shadow the framework's own Clang module of the same name.
# The XCFramework is not committed; scripts/package-mobile.mjs stages it.

require 'json'

package = JSON.parse(File.read(File.join(__dir__, 'package.json')))

Pod::Spec.new do |s|
  s.name             = 'ZcashUtilsReactNative'
  s.version          = package['version']
  s.summary          = package['description']
  s.homepage         = package['homepage']
  s.license          = package['license']
  s.author           = 'Ledger'
  s.platforms        = { :ios => '16.4' }
  s.swift_version    = '5.0'
  s.source           = { :git => 'https://github.com/LedgerHQ/ledger-zcash-utils.git', :tag => "v#{s.version}" }

  s.source_files        = 'ios/*.{swift,m}'
  s.vendored_frameworks = 'ios/ZcashFfiMobile.xcframework'

  s.dependency 'React-Core'
end
