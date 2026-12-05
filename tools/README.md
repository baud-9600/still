# tools

Helper scripts for building signed releases and linking Still on a device that cannot
scan its own screen.

## Scripts

- [`release-apk.sh`](release-apk.sh) — end-to-end release build and signing script:
  1. Compiles and packs the `arm64` Rust native library (`boltffi pack android --release`).
  2. Builds the R8-minified release APK (`gradle :app:assembleRelease`).
  3. Signs the APK into `dist/still-<version>.apk` using `release.keystore` and credentials
     from gitignored `local.properties` (`still.signing.*`).
  4. When `still.signing.lineage` is set in `local.properties`, signs with APK Signature
     Scheme v3 (`--min-sdk-version 31 --rotation-min-sdk-version 31`) so installs from an
     older signing key upgrade in place on Android 12+ without uninstalling, then verifies
     both the APK signature and lineage with `apksigner`.
- [`show-link-code.sh`](show-link-code.sh) & [`QrPage.java`](QrPage.java) — reads Still's
  ephemeral `StillLink` QR URL over `adb logcat` and opens it in a desktop browser so the
  official Signal app on the same phone can scan it. Requires Java and a prior Gradle
  build (for the cached `zxing` core jar).
