# app

Android application module wiring [`still-ui`](../still-ui/README.md) screens to
[`signal-bridge`](../signal-bridge/README.md), managing navigation, media capture/playback,
Android backup exclusions, and release APK packaging.

## Files

| File | Responsibility |
|---|---|
| [`MainActivity.kt`](src/main/java/com/kongeskog/still/MainActivity.kt) | Single-activity Compose host: back-stack navigation, notification deep-links, lock-screen call presentation, permission requests, and clean in-process restart after linking or promoting to main device. |
| [`Media.kt`](src/main/java/com/kongeskog/still/Media.kt) | Streaming file import (`importUri`, capped at 100 MiB into `cacheDir/outbox`), `VoiceRecorder` (AAC `.m4a`), off-main-thread `VoicePlayer` (decrypts `.stla` into a zeroizing `MediaDataSource`), `launchFileViewer` via `FileProvider`, and `clearOpenCache` / `clearOutboxCache`. |
| [`DemoActivity.kt`](src/debug/java/com/kongeskog/still/DemoActivity.kt) | Debug-only activity rendering every `still-ui` screen with sample data for layout work and screenshots. |
| [`AndroidManifest.xml`](src/main/AndroidManifest.xml) | Permissions, `ConnectionService` foreground service (`phoneCall` + `microphone`), `BootReceiver`, `FileProvider`, and `allowBackup="false"`. |
| [`data_extraction_rules.xml`](src/main/res/xml/data_extraction_rules.xml) & [`backup_rules.xml`](src/main/res/xml/backup_rules.xml) | Explicitly exclude all app domains from both cloud backup and Android 12+ device-to-device transfer so Keystore-bound encrypted databases are never copied onto a device without their hardware key. |

## Ephemeral media lifecycle

- **Outgoing (`cacheDir/outbox/`):** picked files and voice recordings stage briefly here
  until Rust encrypts them into `filesDir/attachments/*.stla` and deletes the staging file.
  Swept on app startup (`onCreate`) in case a previous process crashed mid-send.
- **External viewers (`cacheDir/open/`):** non-image/non-voice `.stla` files are streamed
  directly from Rust to an ephemeral file handed to an external viewer via `FileProvider`.
  Swept on `MainActivity.onCreate`, `MainActivity.onResume`, and `ConnectionService.onDestroy`.
- **Photos and voice notes:** decrypted directly into memory (never written to `cacheDir/open/`)
  and zeroed after decode or playback.

## Build variants

Configured in [`build.gradle.kts`](build.gradle.kts):

- `debug` (`com.kongeskog.still.debug`): includes `DemoActivity`; pass `-Pemulator` to
  package `x86_64` alongside `arm64-v8a`.
- `preview` (`com.kongeskog.still.rust`): R8-minified side-by-side build for testing next
  to a production install.
- `release` (`com.kongeskog.still`): R8-minified `arm64-v8a` production build.

## Signing and releases

For a signed release APK (including APK Signature Scheme v3 signing-key rotation when
`still.signing.lineage` is configured in `local.properties`), run from the repository root:

```sh
./tools/release-apk.sh
```

This packs the `arm64` Rust native library, assembles the release APK, signs it to
`dist/still-<version>.apk`, and verifies both the APK signature and signing lineage with
`apksigner`.
