# still-ui

Stateless Jetpack Compose UI library for Still, built with Mudita's
[MMD](https://github.com/mudita/MMD) components for the Kompakt's E Ink display.
This module has **no dependency on `signal-bridge` or Rust**; every screen takes plain UI
data classes and callbacks.

## Files

| File | Screens & components |
|---|---|
| [`Common.kt`](src/main/java/com/kongeskog/still/ui/Common.kt) | Shared `Screen` chrome, top bar actions (`BarAction`, `BarPrimary`), `SquareButton`, `ListRow`, `NavRow`, `DottedDivider`, and monochrome vector `Icons`. |
| [`ChatScreens.kt`](src/main/java/com/kongeskog/still/ui/ChatScreens.kt) | `ConversationListScreen`, `ConversationScreen` (composer, voice recording bar, bubbles, reactions, quotes), `PhotoScreen`, `MessageScreen`, `CallScreen`, and `AttachmentMedia` in-memory `.stla` bitmap decoding. |
| [`MoreScreens.kt`](src/main/java/com/kongeskog/still/ui/MoreScreens.kt) | `ContactsScreen`, `NewGroupScreen`, `DetailsScreen`, `MemberScreen`, `TimerScreen`, `RenameScreen`, `SafetyNumberScreen`, `SearchScreen`, `SettingsScreen`, and `ConfirmScreen`. |
| [`LinkScreens.kt`](src/main/java/com/kongeskog/still/ui/LinkScreens.kt) | `WelcomeScreen` and `LinkScreen` (QR code rendering for secondary device linking). |
| [`ScanScreen.kt`](src/main/java/com/kongeskog/still/ui/ScanScreen.kt) & [`Scanner.kt`](src/main/java/com/kongeskog/still/ui/Scanner.kt) | Monochrome CameraX + ZXing QR scanner for linking Signal Desktop from the main device. |
| [`SpikeScreen.kt`](src/main/java/com/kongeskog/still/ui/SpikeScreen.kt) | Library self-check diagnostic list (`SpikeScreen`). |

## E Ink design rules

- **Monochrome contrast only:** pure black (`#000000`) on pure white (`#FFFFFF`); no greys,
  shades, or colour cues. Message direction is shown by border weight (2 dp outgoing vs
  1 dp incoming) and corner shape rather than tinted fills.
- **No animations or floating overlays:** pop-up menus and dialogs ghost on E Ink, so
  message actions, confirmations, and pickers are full screens.
- **Direct touch scrolling:** `LazyColumnMMD` uses `scrollStep = 0` so conversations track
  the finger smoothly like Mudita's stock Messages app.

## In-memory photo decoding

`AttachmentMedia.readBytes` is an optional hook wired by `MainActivity` to
`SignalClient.readAttachmentBytes`. When decoding `.stla` attachments, `decode()` fetches
decrypted bytes off the main thread, subsamples directly via `BitmapFactory`, and zeroes
the `ByteArray` in a `finally` block without touching disk.

## Previewing layouts without an account

Use `DemoActivity` in the `app` debug build (`gradle assembleDebug -Pemulator`) to launch
any screen directly with sample data:

```sh
adb shell am start -n com.kongeskog.still.debug/com.kongeskog.still.DemoActivity --es screen chat
```
