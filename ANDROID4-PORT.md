# Termux 0.118.3 port for Android 4.2.2 (API 17), armv7

Target: Samsung SM-T110 (Galaxy Tab 3 Lite 7.0), Android 4.2.2 Jelly Bean (API 17), armv7 32-bit,
Dalvik, 1 GB RAM, CriskeloROM.

Base: `termux/termux-app` tag `v0.118.3`
(commit `5b657c6adf4304e5198951ce815fe0205dcac29c`). Upstream is GPLv3; all changes are source patches.

Build: GitHub Actions only (`.github/workflows/android4-build.yml`, `ubuntu-latest`, public repo).
Output: debug-signed APK (`assembleDebug`), minSdk 17, targetSdk 28, compileSdk 30, armeabi-v7a only.
The upstream dev keystore (`app/dev_keystore.jks`, already public in termux-app) signs the debug APK
with v1 (JAR) + v2 signatures; Android 4.2.2 requires v1.

## Latest runtime fixes (after `android4-v0.4`: no-NEON + API 17 prefix env)

- **Green branch build (no release tag yet):** commit `66f9aa5982d3d9fb1ca741085a618b5672dfe7d0`,
  run https://github.com/Patrick-9936/termux-app-android4/actions/runs/51453674983
  - APK artifact: `termux-app_0.118.3-android4.2.2_armeabi-v7a-debug.apk`, 22,424,004 bytes,
    sha256 `fe6a2131f7b8703d3dfe04bb2bd3e51db1d59d51ef2442379c4d295819cc9e6a`
    (`~/port-app/out/` has APK + `BUILD-INFO.txt` + `API17-AUDIT.txt`).
  - Blocking gates all PASS: API 17 audit (incl. `no-neon` for `libtermux.so` and
    `libtermux-bootstrap.so`), NewApi lint, DEX/manifest/Java/framework checks.
- **No-NEON native libs (commit `9f94783`, included in `android4-v0.4`):** SM-T110/emulator CPU has
  VFPv3-D16 but no usable NEON; NDK r22b clang defaulted to `+neon` (while ELF attributes claimed
  VFPv3-D16), and `fill_stat()` in `libtermux.so` emitted `vld1.32`/`vmovl`/`vst1.64` -> SIGILL.
  `terminal-emulator/build.gradle` and `app/build.gradle` now pass
  `-march=armv7-a -mthumb -mfpu=vfpv3-d16 -mfloat-abi=softfp -fno-vectorize -fno-slp-vectorize`
  (`-mno-neon` is rejected by clang). `scripts/audit-apk-api17.py` disassembles `.text` with
  Capstone (`ARM_GRP_NEON`; mapping symbols when present, otherwise ELF symbols + `.ARM.exidx` +
  per-region ARM/Thumb inference for stripped libs; VFP scalar allowed) and blocks on any
  NEON/Advanced SIMD instruction. Old v0.3 `libtermux.so` failed with the 6 `fill_stat` NEON
  instructions at 0x167c/0x1684/0x1688/0x1694/0x1698/0x16e0; new libs decode 0 NEON
  (libtermux.so: 20 regions, 929 instructions; libtermux-bootstrap.so: 6 regions, 49 instructions).
- **Prefix env for API < 24 bionic (commit `66f9aa5`):** bionic before API 24 ignores `DT_RUNPATH`,
  and the bootstrap second-stage script + `bin/login` have shebang `#!$PREFIX/bin/sh` (dash, which
  NEEDs `libandroid-support.so`), so they failed to load on API 17 before the script could export
  anything. `TermuxShellUtils.buildEnvironment()` now always adds
  `LD_LIBRARY_PATH=$PREFIX/lib[:existing]` (prepended, deduplicated) and, for non-failsafe shells,
  `LD_PRELOAD=$PREFIX/lib/libandroid-compat.so:$PREFIX/lib/libtermux-exec-ld-preload.so[:existing]`
  (fallback `libtermux-exec.so`; each entry only if the file exists; compat first; existing entries
  preserved without duplicates/double-prefixing; helpers `buildTermuxLdLibraryPath()` /
  `buildTermuxLdPreload()`). This covers the TermuxInstaller second stage (via `TermuxTask`),
  `TermuxService` login shells (`TermuxSession`), TermuxTask, and TermuxFileUtils/TermuxUtils
  tasks because they all use `TermuxShellEnvironmentClient` -> `TermuxShellUtils.buildEnvironment`.
  The only other exec path is `/system/bin/getprop` via ProcessBuilder in `AndroidUtils` (no Termux
  prefix libs). Failsafe sessions use `/system/bin/sh` and intentionally skip `LD_PRELOAD`.

## API 17 hardening pass (app side, after `android4-v0.2`)

- **Latest green branch build (no release tag yet):** commit `c38d52c220ee25f1e8d27cb43d8287f373377709`,
  run https://github.com/Patrick-9936/termux-app-android4/actions/runs/51405659039
  - APK artifact: `termux-app_0.118.3-android4.2.2_armeabi-v7a-debug.apk`, 18,608,811 bytes,
    sha256 `6d62e77127f709732d10f842d0e613dd154eedb7658d7882e8a2324c5b32558c`
    (`~/port-app/out/` also has `BUILD-INFO.txt` + `API17-AUDIT.txt`).
  - Built with the `bootstrap-api17-v0.2-compat` bootstrap (13,155,432 B `.so`); v0.3 integration
    is done separately by main.
- **Deterministic API 17 audit (blocking in CI):** `scripts/audit-apk-api17.py`
  (`--apk ... --api17-jar "$ANDROID_HOME/platforms/android-17/android.jar" --report dist/API17-AUDIT.txt`).
  CI installs `platforms;android-17` (fallback: Sable `android-platforms` mirror if sdkmanager
  drops the old platform) and uploads `API17-AUDIT.txt` with the APK artifact. It parses the APK,
  binary AndroidManifest, all `classes*.dex` and ELF notes without external Python packages and
  fails the build on:
  - missing v1 JAR signature entries, non-armeabi-v7a libs, missing `libtermux.so`, ELF API note != 17;
  - manifest `minSdkVersion != 17`, `targetSdkVersion != 28`, application class != `TermuxApplication`,
    missing `android:largeHeap="true"`, `TermuxDocumentsProvider` declared, missing
    `WRITE_EXTERNAL_STORAGE`;
  - any `classes*.dex` not valid DEX 035, any call_site/method_handle (invoke-custom),
    any opcode >= 0xfa (invoke-polymorphic/custom/const-method-*), any concrete interface method;
  - main dex missing `TermuxApplication` / `MultiDex` / `MultiDexExtractor` or no
    `MultiDex.install()` call in `attachBaseContext()`;
  - Java library API > 17 references (against API 17 `android.jar` + dex hierarchy resolution),
    except categorized/allowlisted desugar `j$` runtime wrappers, SDK >= 26-gated `FileUtilsApi26` /
    Guava `MoreFiles` `java.nio.*` code, and non-Termux library code that is either guarded or dead;
  - framework API > 17 references from Termux code not in an explicit allowlist, `sdk_guard`
    entries whose containing method lacks an `SDK_INT` load + branch in bytecode, stale allowlist
    entries, or unallowlisted third-party framework refs in `classes.dex`.
- **Audit before (v0.2 APK, commit `3a69a71`, sha256 `1057a810...`)**: 3 failures —
  `largeHeap` missing; `TerminalView.onTouchEvent` called `MotionEvent.isButtonPressed()` (API 21)
  unguarded (was hidden from lint by `@TargetApi(23)`); matching stale allowlist entry.
  Java scan: 575 sites (433 desugar `j$` runtime, 103 `java.nio.*` in API 26-gated
  `FileUtilsApi26`/Guava `MoreFiles`, 5 library SDK-guarded, 2 library API-gated, 32
  HiddenApiBypass/Guava dead code/DocumentFile/MbmsHelper), 0 unexpected. Framework scan:
  68 Termux sites, 2005 third-party sites / 1411 unique symbols, 1 unguarded Termux site.
- **Audit after (`c38d52c` APK)**: 0 blocking failures; `RESULT: PASS`. 68/68 Termux framework
  sites allowlisted with verified `SDK_INT` guards (or isolated/unreachable classes); 0 unexpected
  Java refs; 0 stale allowlist entries; main-dex third-party refs only `CoreComponentFactory`
  (API 28 `android:appComponentFactory` attr, ignored on API 17).
- **Runtime fixes in this pass:**
  - `terminal-view/.../TerminalView.java`: added `isButtonPressedCompat()` —
    `MotionEvent.isButtonPressed()` is API 21, not API 18; API 17-20 fall back to
    `MotionEvent.getButtonState() & button` (API 14) for mouse secondary/tertiary buttons.
  - `app/src/main/AndroidManifest.xml`: `android:largeHeap="true"` (13 MB bootstrap zip `byte[]`
    in `loadZipBytes()` + extraction on a 1 GB RAM Dalvik device).
  - `termux-shared/.../NotificationUtils.java`: only set `Notification.BigTextStyle` when
    `notificationBigText != null` (avoids `RemoteViews.setTextViewText(id, null)` on API 17).
  - `TermuxInstaller.java`: normalize `./`-prefixed zip entry names (SYMLINKS.txt detection,
    executable chmod and extraction), treat trailing `/` as directory, reject absolute/`..`
    entries. Relevant for swapping in the custom API-17 bootstrap.
  - `termux-bootstrap.c`: return NULL instead of passing a NULL `jbyteArray` to
    `SetByteArrayRegion` on allocation failure.
- **Other static checks done in this pass (documented, no code change needed):**
  - `libtermux.so` undefined symbols all exist in AOSP bionic `android-4.2.2_r1` (including
    `ptsname_r`, `clearenv`, `unlockpt`, `dirfd`, `__errno`, `__sF`, `__cxa_atexit`,
    `__cxa_finalize`); `libtermux-bootstrap.so` only `__cxa_atexit`/`__cxa_finalize`.
  - `Theme.Termux`, `Theme.Termux.Black`, `TermuxAlertDialogStyle`, AppCompat base themes and all
    other base-config style resources: 0 framework attr items missing from API 17 and 0 framework
    parents missing from API 17 (checked against `R$attr`/`R$style` constants from android-17.jar;
    AAPT2 version-qualifies v19/v21 items). Vector app icons have PNG fallbacks at all densities
    in `drawable-*-v4`; adaptive icons only in `mipmap-anydpi-v26` with PNG `-v4` fallbacks; no
    `res/font`/`@font`; `android:fontFamily="monospace"` is API 16.
  - `OsCompat` JNI `stat` array mapping matches `FileAttributes.loadFromStatArray`
    (`compat.c` `#if __ANDROID_API__ < 21` legacy struct stat fields); `FileDescriptor.getInt$()`
    reflection has private-field fallback; `getSerialNumberForUser`/`Process.myUserHandle()` are
    API 17; `Build.SUPPORTED_*ABIS`, `isProfileOwnerApp`, `Activity.requestPermissions`,
    `Settings.canDrawOverlays`, `isIgnoringBatteryOptimizations`, `NotificationChannel`,
    `VibrationEffect`, `SoundPool.Builder`, `WindowInsets` helpers, `ActionMode.hide`,
    `ActionMode.Callback2`, `PopupWindow` transitions, `InputEvent.isFromSource`,
    `Canvas.drawTextRun`, `ScaleGestureDetector.setQuickScaleEnabled`, `setColor`, and the hidden
    `RunCommandService.startForegroundService` / `ReportActivity.finishAndRemoveTask` inherited
    calls are all behind verified `SDK_INT` guards or in API-gated helper classes / unreachable
    `TermuxDocumentsProvider`.
  - Remaining `java.*` API > 17 refs are only: desugar wrappers (`j$/$r8$wrapper*`,
    `j$/time/TimeConversions`, `j$/util/OptionalConversions` — bridges to API 24+ platform types,
    never executed on API 17), `java.nio.file`/`SeekableByteChannel` in API 26-gated
    `FileUtilsApi26` + Guava `MoreFiles`, `HiddenApiBypass` (called only from
    `ReflectionUtils` behind `SDK_INT >= P`), and unused Guava 24.1-jre code (`CharSource`,
    `ByteSource`, `FuturesGetChecked`, `ServiceManager` have no callers outside Guava).

## Current status (`android4-v0.1`)

- **Release:** https://github.com/Patrick-9936/termux-app-android4/releases/tag/android4-v0.1
  - Tag `android4-v0.1` -> commit `3374834d56462ead8d03c29231c869d38372e721` (the code commit the
    release was built from; later commits only update docs).
  - Tag build (green): https://github.com/Patrick-9936/termux-app-android4/actions/runs/51366406126
  - APK asset: `termux-app_0.118.3-android4.2.2_armeabi-v7a-debug.apk`, 31,612,636 bytes,
    sha256 `42b1da8587df7ba053ed458570d106bfb56f9606e35df719cbf217344a0f64e7` (local copy in
    `~/port-app/out/`, `BUILD-INFO.txt` next to it).
  - Reproducible: `0ffb59b` branch run 51364097359 and the tagged commit `3374834` produce the
    same APK sha256.
- Branch `android4` prior verified green runs: `3374834` (run 51365751703, blocking lint gate),
  `0ffb59b` (run 51364097359, terminal-view API 17 fixes), `844fe4f` (run 51361769946, compile
  fix); the broken commit was `bca4423` (run 51357968749).
- Lint is now **blocking** on `NewApi` findings (any severity) and on any lint `Error` across
  `:app`, `:termux-shared`, `:terminal-view`, `:terminal-emulator`. Current reports: 0 errors,
  0 `NewApi` findings; only `InlinedApi` warnings for compile-time constants that javac inlines
  (`NotificationManager.IMPORTANCE_HIGH`, `Intent.FLAG_ACTIVITY_NEW_DOCUMENT`,
  `DocumentsContract.Root.FLAG_SUPPORTS_IS_CHILD`) and manifest attributes ignored on API 17.
- APK verified (local `aapt2`/`apksigner`/`readelf` + CI `BUILD-INFO.txt`): package `com.termux`
  0.118.3 (versionCode 1002), minSdk 17, targetSdk 28, compileSdk 30, native-code `armeabi-v7a`
  only (`lib/armeabi-v7a/libtermux.so` 9,112 B, `lib/armeabi-v7a/libtermux-bootstrap.so`
  26,517,608 B); 3 dex files (`classes.dex`, `classes2.dex`, `classes3.dex`) all dex 035;
  v1 JAR + v2 signatures verify (`META-INF/CERT.SF` + `META-INF/CERT.RSA`); both native libs have
  `.note.android.ident` API level 0x11 (17), NDK r22b, no `__open_2`/`__register_atfork`;
  `libtermux.so` undefined symbols are all API-17 libc; `MultiDex.install()` in
  `TermuxApplication.attachBaseContext`; core library desugaring (desugar_jdk_libs 1.1.5) with
  `j$/util/...` classes present.

## Summary of changes

### Build configuration
- `gradle.properties`: `minSdkVersion` 24 -> 17.
- `app/build.gradle`:
  - `buildToolsVersion "30.0.3"`, NDK stays `22.1.7171670`.
  - `multiDexEnabled true` + `androidx.multidex:multidex:2.0.1` (legacy multidex for Dalvik).
  - `coreLibraryDesugaringEnabled true` + `com.android.tools:desugar_jdk_libs:1.1.5`
    (rewrites `java.util.function`, `java.util.stream`, `java.time`, `Optional`, default/static
    interface methods to `j$.*`).
  - `ndk.abiFilters 'armeabi-v7a'`; ABI splits disabled (AGP forbids both at once).
  - `downloadBootstrap` supports override env vars / repo Variables (see `BOOTSTRAP.md`); only the
    `arm` blob is downloaded/bundled; added `Application.mk` (`APP_PLATFORM=android-17`).
  - cFlags add `-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0` so libc calls link against plain API-17
    symbols (`open` instead of `__open_2`).
- `terminal-emulator/build.gradle`: `abiFilters 'armeabi-v7a'`, same `Application.mk` /
  FORTIFY flags for `libtermux.so`.
- `terminal-view/build.gradle`: adds `androidx.core:core:1.6.0` (for `ContextCompat.getDrawable`).
- `termux-shared/build.gradle`: removes `androidx.window:window:1.0.0-alpha09` (ViewUtils now uses
  `Display.getSize/getRealSize`), adds `org.jetbrains:annotations:23.0.0` explicitly (it was only
  present transitively through `androidx.window` -> kotlin-stdlib), and adds
  `androidx.gridlayout:gridlayout:1.0.0` as `api` (weighted `GridLayout.spec(col, FILL, weight)`
  needs API 21 in framework `GridLayout`; `ExtraKeysView` now extends
  `androidx.gridlayout.widget.GridLayout`, so the superclass must be on the `:app` compile classpath).
- `app/build.gradle`: adds `implementation "androidx.gridlayout:gridlayout:1.0.0"` explicitly.

### Multidex
- `TermuxApplication.attachBaseContext()` calls `MultiDex.install(this)` after `super`.
- Result: `classes.dex`, `classes2.dex`, `classes3.dex`, all dex format 035.

### Native libraries
- `libtermux.so` is rebuilt from source with NDK 22.1.7171670 for armeabi-v7a at
  `APP_PLATFORM=android-17` (upstream prebuilt `.so` was API 24).
- `terminal-emulator/src/main/jni/compat.c` (new) + `OsCompat.java` in `com.termux.terminal`:
  JNI wrappers for `stat`/`lstat`/`fstat`, `chmod`, `symlink`, `readlink`, `kill`, `sysconf`
  against API-17 libc, replacing `android.system.Os` / `OsConstants` / `StructStat` / `ErrnoException`
  (all added in API 21 and absent on API 17).
- `termux.c`: `O_CLOEXEC` fallback define for API 17 headers; `asprintf()` replaced with
  `snprintf()` (not exposed/available for android-17); fork/exec/pty logic unchanged.
- `libtermux-bootstrap.so` is the stock bootstrap blob holder (`.incbin bootstrap-arm.zip`),
  rebuilt for API 17 with the placeholder stock bootstrap. See `BOOTSTRAP.md` to replace it.

### Java / framework API compatibility (API > 17 guarded or replaced)
- `android.system.*` removed everywhere via `OsCompat` (`TermuxInstaller`, `FileUtils`,
  `TermuxTask`, `TerminalSession`, `AndroidUtils`, filesystem package).
- `FileAttributes`/`NativeDispatcher`/`UnixConstants`: rewritten against `OsCompat` native stat
  (13-long array) and literal Linux constants instead of `OsConstants`.
- `FileUtils`: API >= 26 `java.nio.file`/Guava `MoreFiles` calls isolated in `FileUtilsApi26`
  (only loaded after `SDK_INT >= O` check), so `java.nio.file` is never resolved on API 17.
- `java.nio.charset.StandardCharsets` (API 19) replaced with `Charset.forName("UTF-8")` in
  `TerminalEmulator`, `TerminalOutput`, `TerminalSession`, `SharedProperties`, `TermuxTask`,
  `TermuxFileReceiverActivity`.
- `java.util.Objects.equals/requireNonNull` (API 19) replaced with plain Java code
  (`TerminalEmulator.setTitle`, `FileTime`).
- Termux-specific framework calls > API 17:
  - `TermuxInstaller`: `Os.chmod/symlink` -> `OsCompat`; `Context.getExternalFilesDirs` (19)
    guarded with fallback to `getExternalFilesDir`.
  - `TermuxService`/`RunCommandService`/`CrashUtils`/`PluginUtils`: `Notification.Builder.setColor`
    (21) guarded; `NotificationChannel`/`setChannelId` (26) isolated in `NotificationChannelHelper`
    and only called on API >= 26.
  - `PermissionUtils`: `requestPermissions` (23), `Settings.canDrawOverlays` /
    `ACTION_MANAGE_OVERLAY_PERMISSION` (23), `isIgnoringBatteryOptimizations` /
    `ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS` (23) guarded (pre-23 behaviour: permissions at
    install time, overlay granted, no Doze).
  - `PackageUtils.getProfileOwnerPackageNameForUser`: `isProfileOwnerApp` (21) guarded.
  - `ReportActivity.onBackPressed`: `finishAndRemoveTask` (21) guarded -> `finish()`.
  - `TermuxService.actionAcquireWakeLock`: `isIgnoringBatteryOptimizations` (23) guarded.
  - `TermuxTerminalViewClient.onSingleTapUp`: `InputEvent.isFromSource` (18) guarded with source-bit
    fallback.
  - `TermuxOpenReceiver.openFile`: `ParcelFileDescriptor.parseMode` (19) replaced with
    `parseModeCompat` using the same mode bits.
  - `TermuxDocumentsProvider` (extends `DocumentsProvider`, API 19): **removed from
    `AndroidManifest.xml`** because manifest content providers are instantiated at process start
    and would crash API 17 with `NoClassDefFoundError` (API 17 has no DocumentsUI anyway). Class
    kept, annotated `@TargetApi(19)`.
  - `ViewUtils`: `Activity.isInMultiWindowMode()` (24) guarded; `getDisplaySize()` uses
    `Display.getSize()`/`Display.getRealSize()` (API 13/17) instead of `androidx.window`.
  - `KeyboardUtils.isSoftKeyboardVisible`: returns false below API 23 (`getRootWindowInsets`).
  - `TermuxActivityRootView` / `TermuxActivity`: `WindowInsets` / `setOnApplyWindowInsetsListener`
    (20) moved into `Api20WindowInsetsHelper` loaded only on API >= 20; status/nav bar heights stay
    0 on API 17 (non-translucent window).
  - `TermuxTerminalSessionClient`: `SoundPool.Builder`/`AudioAttributes` (21) moved into
    `Api21SoundPoolHelper`; pre-21 uses `new SoundPool(1, STREAM_NOTIFICATION, 0)`.
  - `TextSelectionHandleView`: `Context.getDrawable` (21) -> `ContextCompat.getDrawable`;
    `PopupWindow.setWindowLayoutType/setEnterTransition/setExitTransition` (23) guarded (API 17
    uses the default popup window type and no transitions).
  - `TerminalView`: `InputEvent.isFromSource` (18) replaced with `isFromSourceCompat` (source-bit
    check on API 17) at all 4 call sites; `ActionMode.hide(int)` (23, floating toolbar) guarded
    (no floating toolbar exists before API 23, so those calls are no-ops on API 17).
  - `TerminalRenderer`: `Canvas.drawTextRun` (23) guarded; API 17 uses
    `Canvas.drawText(char[], int, int, float, float, Paint)` (runs are LTR-only).
  - `GestureAndScaleRecognizer`: `ScaleGestureDetector.setQuickScaleEnabled` (19) guarded (quick
    scale does not exist before API 19 anyway).
  - `TextSelectionCursorController`: API 23 floating ActionMode (`ActionMode.Callback2`,
    `startActionMode(callback, TYPE_FLOATING)`) isolated in `Api23ActionModeHelper`
    (`@RequiresApi(23)`, only loaded on API >= 23); API 17-22 falls back to the classic
    `startActionMode(ActionMode.Callback)` contextual action bar. `computeSelectionContentRect()`
    moved to a package-private method used by the helper.
  - `termux-shared`: `String.codePoints()` (24) replaced with a manual `codePointAt` loop in
    `TerminalExtraKeys`; `Build.SUPPORTED_ABIS`/`SUPPORTED_32_BIT_ABIS`/`SUPPORTED_64_BIT_ABIS`
    (21) guarded in `AndroidUtils` with `CPU_ABI`/`CPU_ABI2` fallback;
    `FileUtilsApi26`/`NotificationChannelHelper` annotated `@RequiresApi(O)`;
    stream/lambda uses annotated `@SuppressLint("NewApi")` (desugared to `j$.*` by D8).

### Resources / manifest
- `app/src/main/res/values/styles.xml`: `Theme.Termux` / `Theme.Termux.Black` /
  `TermuxAlertDialogStyle` reparented from `@android:style/Theme.Material.*` (API 21+, missing on
  API 17) to `Theme.AppCompat.Light.NoActionBar`, `Theme.AppCompat.NoActionBar`,
  `Theme.AppCompat.Light.Dialog.Alert` with AppCompat `colorPrimary/colorPrimaryDark/colorAccent`
  and `alertDialogTheme`. AAPT2 automatically version-qualifies API 19/21 platform attributes
  (`statusBarColor`, `windowTranslucentStatus`, etc.) so API 17 loads the base config only.
- `AndroidManifest.xml`: HelpActivity theme `@android:style/Theme.Material.Light.DarkActionBar`
  -> `@style/Theme.AppCompat.Light.DarkActionBar`; DocumentsProvider removed (see above).
- Ripple drawables (`<ripple>` is API 21+ and crashes if inflated on API 17):
  `session_ripple.xml` / `session_ripple_black.xml` moved to `res/drawable-v21/`; API 17 fallbacks
  (solid `<shape>`) added in `res/drawable/`.
- Vector drawables (`ic_settings`, `ic_service_notification`, `ic_error_notification`,
  `text_select_handle_*`, etc.): AGP 4.2.2 auto-generates PNG fallbacks into
  `res/drawable-*-v4/*.png` for API < 21 (verified in the built APK: PNGs at ldpi..xxxhdpi plus
  vector XML under `drawable-anydpi-v21`).

### CI (`android4-build.yml`)
- `ubuntu-latest`: Java 11 for Gradle (setup-java), Java 17 (`JAVA_HOME_17_X64`) only for the
  modern `sdkmanager`; installs `platforms;android-30`, `build-tools;30.0.3`,
  `ndk;22.1.7171670`, `platform-tools`.
- Caches `~/.gradle/caches`, `~/.gradle/wrapper`, and the stock arm bootstrap zip (key includes
  bootstrap version; override vars bypass it).
- Runs `./gradlew --no-daemon assembleDebug`, inspects the APK (`aapt2 dump badging`,
  `apksigner verify --verbose`, dex headers via `dexdump`, `unzip -l`), writes `BUILD-INFO.txt`.
- Uploads APK + `BUILD-INFO.txt` as artifact `termux-app-android4-debug-apk`.
- On tags `android4-v*` creates a GitHub Release (softprops/action-gh-release) with the APK and
  `BUILD-INFO.txt`.
- Blocking lint step runs `lintDebug` for app + library modules and fails the build on any
  `NewApi` finding or lint `Error`; it also prints `NewApi`/`InlinedApi`/`UnusedAttribute` findings.
  Reports uploaded as `lint-reports`.

## Statically verified in the built APK
- `aapt2 dump badging`: `package com.termux versionCode 1002 versionName 0.118.3`,
  `sdkVersion:'17'`, `targetSdkVersion:'28'`, `native-code: 'armeabi-v7a'`.
- `apksigner verify --verbose`: `Verifies`, v1 (JAR) true, v2 true.
- Dex: `classes.dex`, `classes2.dex`, `classes3.dex`, all magic `dex\n035\0`.
- `lib/armeabi-v7a/libtermux.so` (rebuilt): ELF32 ARM, `.note.android.ident` API level 0x11 (17),
  NDK r22b (22.1.7171670); undefined symbols limited to API-17 libc (`open`, `stat`, `lstat`,
  `fstat`, `chmod`, `symlink`, `readlink`, `kill`, `sysconf`, etc.); no `__register_atfork`, no
  `__open_2` after disabling FORTIFY.
- `lib/armeabi-v7a/libtermux-bootstrap.so`: ELF32 ARM, exports
  `Java_com_termux_app_TermuxInstaller_getZip`, undefined symbols only `__cxa_atexit@LIBC`,
  `__cxa_finalize@LIBC`; ~26.5 MB (stock bootstrap placeholder).
- Desugaring: no `java.util.function/stream/time` class definitions in dex; calls rewritten to
  `j$/util/...` (`j$/util/Collection$-EL`, `Collection$-CC`, `j$/util/stream/...`, `j$/util/function/...`);
  no `StandardCharsets`, no `java.util.Objects`, no `java.nio.file` in app code paths (only in
  Guava `MoreFiles` / `FileUtilsApi26` which are gated by `SDK_INT >= O`).
- Manifest: only `TermuxOpenReceiver$ContentProvider` remains; HelpActivity uses
  `Theme.AppCompat.Light.DarkActionBar`; application theme `Theme.Termux` compiles to base config
  (API 17-safe items) + v19/v21 configs.

## Known runtime risks / untested on the real tablet
- **After the API 17 hardening pass (`c38d52c`), remaining risks are device-only:** Dalvik
  class-verification behaviour for AndroidX method overrides whose signatures mention API 24+
  Java types (`ArraySet.forEach/stream/removeIf/...`, `SafeIterableMap`, etc. — bodies contain
  D8 `$r8$wrapper` bridges but are only called by platform API 24+ code) and `TerminalView`
  autofill overrides (`@RequiresApi(26)`, never called on API 17); classic API 17-22 text selection
  (ActionMode.Callback + PopupWindow handles); `/sdcard`->`~/storage` symlink creation with the
  ROM's mount flags; first-boot bootstrap extraction on a 1 GB RAM device (largeHeap added);
  `bootstrap-api17-v0.2-compat` DT_RUNPATH/libandroid-compat issues being fixed in bootstrap v0.3
  (see `BOOTSTRAP.md`); Guava 24.1-jre dead JRE-only code (no callers outside Guava).
- **Bootstrap placeholder is API 24 (historical v0.1 note; v0.2+ embeds the custom API-17 bootstrap,
  see `BOOTSTRAP.md`)**: first green APK embeds the stock upstream API-24
  bootstrap (`2025.03.28-r1+apt-android-7`). Its binaries/linker will not run on Android 4.2.2.
  The app's own extraction/symlink/chmod code paths are rewritten to work on API 17 (`OsCompat`),
  but a real run needs the custom API-17 bootstrap dropped in per `BOOTSTRAP.md`. Not yet verified.
- **Dalvik class verification**: AndroidX classes (e.g. `androidx.collection.ArraySet`,
  `SafeIterableMap`) keep unrewritten override methods whose signatures mention
  `java.util.function.Consumer` / `java.util.stream.Stream` (D8 does not rewrite overrides of
  platform library methods). They are dead code on API 17 but need a real Dalvik device to confirm
  the verifier tolerates them without `VerifyError`/`NoClassDefFoundError`. Same for
  `TerminalView` autofill overrides (`AutofillValue`/`AutofillManager`, API 26) and
  `BellHandler`/`VibrationEffect` references — guarded and never called on API 17, but only
  testable on device.
- **AndroidX runtime behaviour on API 17**: AppCompat 1.3.1 / Material 1.4.0 / Preference 1.1.1 /
  DrawerLayout / ViewPager / Markwon 4.6.2 / Guava 24.1-jre are compiled against newer SDKs; their
  minSdk is <= 17 and they are expected to work, but the full UI (drawer, settings fragments,
  extra keys, markdown/report screens) was not executed here.
- **Termux shell startup**: `TerminalSession` fork/exec of `$PREFIX/bin/login`, `TermuxService`
  foreground notification, `termux-exec` / `LD_PRELOAD` behaviour, and `linker` paths on 4.2.2
  depend on the custom bootstrap and were not run.
- **Storage**: `/sdcard` vs `/storage/emulated/0` paths on 4.2.2; `TermuxInstaller.setupStorageSymlinks`
  uses `Environment` APIs and `context.getExternalFilesDir(null)` fallback (no multi-user external
  dirs on API 17). Symlink creation via `OsCompat.symlink` on `/sdcard` may fail if the ROM mounts
  it `noexec`/FAT-like; behaviour must be checked on the tablet.
- **WebView help activity** uses `settings.setAppCacheEnabled(false)` (still present on API 17).
- **Lint**: `NewApi` is now clean (0 findings, 0 lint errors) across `:app`, `:termux-shared`,
  `:terminal-view` and `:terminal-emulator`, and is enforced as a blocking CI gate. Only
  `InlinedApi` warnings remain for compile-time constants that are safely inlined by javac.
- **Text selection on API 17-22**: uses the classic `startActionMode(ActionMode.Callback)` action
  bar (API 23 floating `Callback2` path is isolated and unused on API 17) and PopupWindow handles
  without `setWindowLayoutType`; logic is guarded but only testable on device.
- **Release build (minify/proguard)** is not produced; only debug APK is built. v1+v2 signature
  verified on the debug APK.
- `TermuxDocumentsProvider` SAF support is intentionally unavailable on API 17 (no DocumentsUI).
- Notification behaviour on API 17 uses the legacy priority/defaults path (`setChannelId` skipped).
