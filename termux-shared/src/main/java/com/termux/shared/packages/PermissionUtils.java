package com.termux.shared.packages;

import android.annotation.SuppressLint;
import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.PowerManager;
import android.provider.Settings;

import androidx.core.content.ContextCompat;

import com.termux.shared.R;
import com.termux.shared.logger.Logger;

import java.util.Arrays;

public class PermissionUtils {

    public static final int REQUEST_GRANT_STORAGE_PERMISSION = 1000;

    public static final int REQUEST_DISABLE_BATTERY_OPTIMIZATIONS = 2000;
    public static final int REQUEST_GRANT_DISPLAY_OVER_OTHER_APPS_PERMISSION = 2001;

    private static final String LOG_TAG = "PermissionUtils";


    public static boolean checkPermission(Context context, String permission) {
        if (permission == null) return false;
        return checkPermissions(context, new String[]{permission});
    }

    public static boolean checkPermissions(Context context, String[] permissions) {
        if (permissions == null) return false;

        int result;
        for (String p:permissions) {
            result = ContextCompat.checkSelfPermission(context,p);
            if (result != PackageManager.PERMISSION_GRANTED) {
                return false;
            }
        }
        return true;
    }



    public static void requestPermission(Activity activity, String permission, int requestCode) {
        if (permission == null) return;
        requestPermissions(activity, new String[]{permission}, requestCode);
    }

    public static void requestPermissions(Activity activity, String[] permissions, int requestCode) {
        if (activity == null || permissions == null) return;

        int result;
        // Android 4.2.2 port: runtime permission requests (Activity.requestPermissions) were added in
        // API 23; on API < 23 permissions are granted at install time and cannot be requested at runtime.
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) {
            Logger.logDebug(LOG_TAG, "Skipping runtime permission request on API < 23 for: " + Arrays.toString(permissions));
            return;
        }

        Logger.showToast(activity, activity.getString(R.string.message_sudo_please_grant_permissions), true);
        try {Thread.sleep(1000);} catch (InterruptedException e) {e.printStackTrace();}

        for (String permission:permissions) {
            result = ContextCompat.checkSelfPermission(activity, permission);
            if (result != PackageManager.PERMISSION_GRANTED) {
                Logger.logDebug(LOG_TAG, "Requesting Permissions: " + Arrays.toString(permissions));
                try {
                    activity.requestPermissions(new String[]{permission}, requestCode);
                } catch (Exception e) {
                    Logger.logStackTraceWithMessage(LOG_TAG, "Failed to request permissions with request code " + requestCode + ": " + Arrays.toString(permissions), e);
                }
            }
        }
    }



    public static boolean checkDisplayOverOtherAppsPermission(Context context) {
        // Android 4.2.2 port: Settings.canDrawOverlays() was added in API 23. On API < 23
        // SYSTEM_ALERT_WINDOW is granted at install time since it is declared in the manifest.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M)
            return Settings.canDrawOverlays(context);
        return true;
    }

    public static void requestDisplayOverOtherAppsPermission(Activity context, int requestCode) {
        // Android 4.2.2 port: ACTION_MANAGE_OVERLAY_PERMISSION does not exist on API < 23.
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) return;
        Intent intent = new Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION, Uri.parse("package:" + context.getPackageName()));
        context.startActivityForResult(intent, requestCode);
    }

    public static boolean validateDisplayOverOtherAppsPermissionForPostAndroid10(Context context, boolean logResults) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return true;
        
        if (!PermissionUtils.checkDisplayOverOtherAppsPermission(context)) {
            if (logResults)
                Logger.logWarn(LOG_TAG, context.getPackageName() + " does not have Display over other apps (SYSTEM_ALERT_WINDOW) permission");
            return false;
        } else {
            if (logResults)
                Logger.logDebug(LOG_TAG, context.getPackageName() + " already has Display over other apps (SYSTEM_ALERT_WINDOW) permission");
            return true;
        }
    }



    public static boolean checkIfBatteryOptimizationsDisabled(Context context) {
        // Android 4.2.2 port: PowerManager.isIgnoringBatteryOptimizations() was added in API 23
        // (Doze does not exist on API 17, so battery optimizations are effectively disabled).
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            PowerManager powerManager = (PowerManager) context.getSystemService(Context.POWER_SERVICE);
            return powerManager.isIgnoringBatteryOptimizations(context.getPackageName());
        }
        return true;
    }

    @SuppressLint("BatteryLife")
    public static void requestDisableBatteryOptimizations(Activity activity, int requestCode) {
        // Android 4.2.2 port: ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS does not exist on API < 23.
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) return;
        Intent intent = new Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS);
        intent.setData(Uri.parse("package:" + activity.getPackageName()));
        activity.startActivityForResult(intent, requestCode);
    }

}
