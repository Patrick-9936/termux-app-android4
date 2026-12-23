package com.termux.view.textselection;

import android.graphics.Rect;
import android.os.Build;
import android.view.ActionMode;
import android.view.Menu;
import android.view.MenuItem;
import android.view.View;

import androidx.annotation.RequiresApi;

import com.termux.view.TerminalView;

/**
 * Android 4.2.2 port: isolates {@link ActionMode.Callback2} and
 * {@code View.startActionMode(ActionMode.Callback, int)} / {@link ActionMode#TYPE_FLOATING}, all of
 * which were added in API 23. This class is only loaded on API >= 23 (see
 * {@link TextSelectionCursorController#setActionModeCallBacks()}), so Android 4.2.2 (API 17) Dalvik
 * never resolves the missing framework class.
 */
@RequiresApi(api = Build.VERSION_CODES.M)
final class Api23ActionModeHelper {

    private Api23ActionModeHelper() { }

    static ActionMode startFloatingActionMode(final TerminalView terminalView,
                                              final ActionMode.Callback callback,
                                              final TextSelectionCursorController controller) {
        return terminalView.startActionMode(new ActionMode.Callback2() {
            @Override
            public boolean onCreateActionMode(ActionMode mode, Menu menu) {
                return callback.onCreateActionMode(mode, menu);
            }

            @Override
            public boolean onPrepareActionMode(ActionMode mode, Menu menu) {
                return false;
            }

            @Override
            public boolean onActionItemClicked(ActionMode mode, MenuItem item) {
                return callback.onActionItemClicked(mode, item);
            }

            @Override
            public void onDestroyActionMode(ActionMode mode) {
                // Ignore.
            }

            @Override
            public void onGetContentRect(ActionMode mode, View view, Rect outRect) {
                controller.computeSelectionContentRect(outRect);
            }
        }, ActionMode.TYPE_FLOATING);
    }

}
