import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.library")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.kongeskog.still.bridge"
    compileSdk = 35
    buildToolsVersion = "34.0.0"
    defaultConfig {
        minSdk = 31
        consumerProguardFiles("consumer-rules.pro")
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    sourceSets["main"].java.srcDir("src/main/rust-gen")
}

kotlin { compilerOptions { jvmTarget = JvmTarget.JVM_17 } }

dependencies {
    api("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
    // Signal's calling engine (WebRTC inside). Voice calls only are wired up;
    // all Signal protocol, network, crypto, and encrypted persistence live in Rust (`libstill_ffi.so`).
    implementation("org.signal:ringrtc-android:2.75.0")
    testImplementation("junit:junit:4.13.2")
}
