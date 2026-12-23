// Java, file: termux-shared/src/main/java/com/termux/shared/notification/NotificationChannelHelper.java
//
// Android 4.2.2 (API 17) port: android.app.NotificationChannel and the API 26 Notification.Builder
// methods are isolated here. NotificationUtils only calls this helper when
// Build.VERSION.SDK_INT >= Build.VERSION_CODES.O, so the API 26 classes are never resolved on API 17.

package com.termux.shared.notification;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.content.Context;
import android.os.Build;

import androidx.annotation.RequiresApi;

@RequiresApi(api = Build.VERSION_CODES.O)
public final class NotificationChannelHelper {

    private NotificationChannelHelper() { }

    static void setChannelId(Notification.Builder builder, String channelId) {
        builder.setChannelId(channelId);
    }

    static void createChannel(Context context, String channelId, CharSequence channelName, int importance) {
        NotificationChannel channel = new NotificationChannel(channelId, channelName, importance);

        NotificationManager notificationManager = NotificationUtils.getNotificationManager(context);
        if (notificationManager != null)
            notificationManager.createNotificationChannel(channel);
    }

}
