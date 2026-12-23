// Java, file: app/src/main/java/com/termux/app/terminal/Api21SoundPoolHelper.java
//
// Android 4.2.2 (API 17) port: SoundPool.Builder and android.media.AudioAttributes were added in
// API 21. Only loaded when Build.VERSION.SDK_INT >= LOLLIPOP; pre-21 uses new SoundPool(stream, ...).

package com.termux.app.terminal;

import android.media.AudioAttributes;
import android.media.SoundPool;
import android.os.Build;

import androidx.annotation.RequiresApi;

@RequiresApi(api = Build.VERSION_CODES.LOLLIPOP)
final class Api21SoundPoolHelper {

    private Api21SoundPoolHelper() { }

    static SoundPool createBellSoundPool() {
        return new SoundPool.Builder().setMaxStreams(1).setAudioAttributes(
            new AudioAttributes.Builder().setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                .setUsage(AudioAttributes.USAGE_ASSISTANCE_SONIFICATION).build()).build();
    }

}
