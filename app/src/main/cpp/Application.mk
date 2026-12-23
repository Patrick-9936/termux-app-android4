# Termux Android 4.2.2 (API 17) armv7 port: build only for armeabi-v7a and link against API 17 bionic.
# Note: AGP 4.2.2 passes APP_PLATFORM=android-<minSdkVersion> from gradle.properties on the command line,
# which takes precedence; these values document and back up the intent.
APP_PLATFORM := android-17
APP_ABI := armeabi-v7a
