// Java, file: app/src/main/java/com/termux/app/terminal/Api20WindowInsetsHelper.java
//
// Android 4.2.2 (API 17) port: android.view.WindowInsets and View.setOnApplyWindowInsetsListener
// (and View.onApplyWindowInsets) were added in API 20. This helper is only instantiated when
// Build.VERSION.SDK_INT >= KITKAT_WATCH, so API 20+ classes are never resolved on API 17.
// On API 17 the window is not translucent (windowTranslucentStatus is API 19+) so the status bar
// and navigation bar are laid out by the system and no inset bookkeeping is required.

package com.termux.app.terminal;

import android.os.Build;
import android.view.View;
import android.view.WindowInsets;

import androidx.annotation.RequiresApi;
import androidx.core.view.WindowInsetsCompat;

import com.termux.app.TermuxActivity;

@RequiresApi(api = Build.VERSION_CODES.KITKAT_WATCH)
public final class Api20WindowInsetsHelper {

    private Api20WindowInsetsHelper() { }

    public static void attach(final TermuxActivity activity, View rootView, View content) {
        rootView.setOnApplyWindowInsetsListener(new View.OnApplyWindowInsetsListener() {
            @Override
            public WindowInsets onApplyWindowInsets(View v, WindowInsets insets) {
                TermuxActivityRootView.setStatusBarHeight(
                    WindowInsetsCompat.toWindowInsetsCompat(insets).getInsets(WindowInsetsCompat.Type.statusBars()).top);
                // Let view window handle insets however it wants
                return v.onApplyWindowInsets(insets);
            }
        });

        content.setOnApplyWindowInsetsListener(new View.OnApplyWindowInsetsListener() {
            @Override
            public WindowInsets onApplyWindowInsets(View v, WindowInsets insets) {
                activity.setNavBarHeight(insets.getSystemWindowInsetBottom());
                return insets;
            }
        });
    }

}
