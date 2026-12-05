# The calling engine is driven from native code by name.
-keep class org.signal.ringrtc.** { *; }
-keep class org.webrtc.** { *; }

# BoltFFI JNI bridge and callbacks for Still's Rust core (`libstill_ffi.so`).
-keep class com.kongeskog.still.bridge.rust.** { *; }
-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod
-dontwarn org.signal.ringrtc.**
-dontwarn org.webrtc.**
