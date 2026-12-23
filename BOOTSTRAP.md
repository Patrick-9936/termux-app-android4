# Bootstrap blob: how it is embedded and how to replace it

## How the stock bootstrap is embedded

1. `app/build.gradle` task `downloadBootstraps` (a dependency of every variant's `javaCompile`)
   calls `downloadBootstrap("arm", <sha256>, "2025.03.28-r1+apt-android-7")`.
2. The zip is saved to `app/src/main/cpp/bootstrap-arm.zip` (only the `arm` blob is used by this
   port; it is the one that ends up in the armeabi-v7a APK).
3. `app/src/main/cpp/termux-bootstrap-zip.S` does `.incbin "bootstrap-arm.zip"` into `.rodata`
   (symbols `blob` / `blob_size`), next to `termux-bootstrap.c` which exports
   `Java_com_termux_app_TermuxInstaller_getZip()`. NDK builds this into
   `lib/armeabi-v7a/libtermux-bootstrap.so` inside the APK.
4. At runtime `TermuxInstaller.loadZipBytes()` does `System.loadLibrary("termux-bootstrap")` and
   `getZip()`, then `TermuxInstaller.setupBootstrapIfNeeded()` extracts the zip to
   `$STAGING_PREFIX` (`/data/data/com.termux/files/usr-staging`), creates symlinks from
   `SYMLINKS.txt` via `OsCompat.symlink`, renames it to `$PREFIX`, and runs
   `etc/termux/bootstrap/termux-bootstrap-second-stage.sh` if present.

## Current bootstrap (android4-v0.2+)

Release `android4-v0.1` embedded the **stock upstream API-24 bootstrap** as a placeholder.
Starting with `android4-v0.2` the workflow embeds the custom API-17 bootstrap
`bootstrap-arm-api17-v0.5-compat.zip` from release `bootstrap-api17-v0.5-compat` in
`Patrick-9936/termux-packages-android4` via the repository Variables:

```
TERMUX_BOOTSTRAP_ARM_URL    = https://github.com/Patrick-9936/termux-packages-android4/releases/download/bootstrap-api17-v0.5-compat/bootstrap-arm-api17-v0.5-compat.zip
TERMUX_BOOTSTRAP_ARM_SHA256 = 6054c550417e4cb90842c82b4e1f801a183dfd4c80ba3d7179190aafa8f3ebf8
```

It contains 41 API-17-built packages (apt, dpkg, pkg, bash, dash, coreutils 8.31-6 with the
strtold/strtod recursion fix, curl, openssl with no-asm, libc++, termux-exec, termux-tools,
busybox, nano, unzip, patch, ...), 0 NEON across 446 ELFs, every ELF carrying
`RUNPATH=/data/data/com.termux/files/usr/lib`, `LD_LIBRARY_PATH` exported in `bin/login`, the
bootstrap second-stage postinst script, the `libandroid-compat.so` shim (compat-v0.4 with RUNPATH
added for the audit, sha256 `e0c968896d560ea40472256de8273f37f571d4bdf7e41227ee1d457a2447a3e9`)
in `lib/`, and a patched `bin/login` that preloads `libandroid-compat.so` first, then
`libtermux-exec-ld-preload.so`. APT points at
`https://patrick-9936.github.io/termux-packages-android4/apt stable main`. The app-side
`TermuxShellUtils.buildEnvironment()` exports `LD_LIBRARY_PATH=$PREFIX/lib` and the ordered
`LD_PRELOAD` for all prefix shell launches, which API 17 bionic needs because it ignores
`DT_RUNPATH`. The replacement mechanism below remains fully functional for future bootstrap drops.

## Where to replace it

You do **not** need to edit `app/build.gradle` or the workflow. Either commit a zip or set
GitHub repository Variables (Settings -> Secrets and variables -> Actions -> Variables) or run
the workflow with env overrides:

| Override | Meaning |
|---|---|
| `TERMUX_BOOTSTRAP_ARM_URL` | Download the arm bootstrap from this URL instead of the upstream release. |
| `TERMUX_BOOTSTRAP_ARM_SHA256` | Expected SHA-256 of the zip (enforced when set; recommended with URL). |
| `TERMUX_BOOTSTRAP_ARM_FILE` | Path (on the CI runner / local build host) to an existing zip to copy in; takes precedence over URL. SHA-256 optional unless `..._SHA256` is also set. |

Notes:

- Only the `arm` arch variable is used for the armv7 port (`bootstrap-arm.zip`).
- With a URL/File override and **no** `SHA256`, verification is skipped (the actual SHA-256 is
  printed in the Gradle log) and any cached stock blob is ignored/overwritten.
- With only `TERMUX_BOOTSTRAP_ARM_SHA256` set (no URL/File), the stock URL is used with your
  checksum.
- Committing `app/src/main/cpp/bootstrap-arm.zip` also works: `downloadBootstrap` reuses an
  existing local file when its SHA-256 matches the effective expected checksum. Because the stock
  checksum will not match a custom blob, either pair the committed file with
  `TERMUX_BOOTSTRAP_ARM_SHA256=<its sha256>` or point `TERMUX_BOOTSTRAP_ARM_FILE` at it.
- The workflow's `Cache stock bootstrap placeholder (arm)` cache step only caches
  `app/src/main/cpp/bootstrap-arm.zip` under a stock-version key; overrides with URL/File and no
  SHA ignore the restored stock file, and a mismatching SHA forces a re-download/re-copy.

### Example: replace from a release asset URL

Repository Variables:

```
TERMUX_BOOTSTRAP_ARM_URL    = https://github.com/<owner>/<repo>/releases/download/<tag>/bootstrap-arm.zip
TERMUX_BOOTSTRAP_ARM_SHA256 = <sha256 hex>
```

Then re-run the `Android 4.2.2 (API 17) build` workflow. The resulting APK contains the custom
bootstrap as `lib/armeabi-v7a/libtermux-bootstrap.so`; check its size / sha256 in `BUILD-INFO.txt`.

### Verifying the blob inside the APK

```sh
unzip -p app.apk lib/armeabi-v7a/libtermux-bootstrap.so > libtermux-bootstrap.so
# The zip starts at the `blob` symbol; extract bytes from its offset or simply compare the size:
ls -l libtermux-bootstrap.so
unzip -l app.apk | grep libtermux-bootstrap.so
```

`TermuxInstaller` expects the archive shown by upstream: entries relative to `$PREFIX`, plus a
`SYMLINKS.txt` with lines `<target>←<link-relative-to-prefix>`, and optionally
`etc/termux/bootstrap/termux-bootstrap-second-stage.sh`.
