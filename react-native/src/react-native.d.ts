// Only the symbol this package imports, so tsc compiles without installing
// React Native (it is a peer dependency of the consuming app).
declare module "react-native" {
  export const NativeModules: Record<string, unknown>;
}
