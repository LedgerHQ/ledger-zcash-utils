package com.facebook.react.bridge

// Stand-ins for the few React Native classes android/.../ZcashFfiModule.kt uses, so the
// module compiles and runs on a plain JVM. The real ones are React Native's own.
interface Promise {
    fun resolve(value: Any?)

    fun reject(code: String?, message: String?)
}

open class ReactApplicationContext

abstract class ReactContextBaseJavaModule(reactContext: ReactApplicationContext) {
    abstract fun getName(): String

    // React Native's BaseJavaModule declares it with an empty body.
    open fun invalidate() {}
}

@Target(AnnotationTarget.FUNCTION)
@Retention(AnnotationRetention.RUNTIME)
annotation class ReactMethod
