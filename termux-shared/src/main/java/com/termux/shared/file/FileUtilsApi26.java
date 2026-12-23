// Java, file: termux-shared/src/main/java/com/termux/shared/file/FileUtilsApi26.java
//
// Android 4.2.2 (API 17) port: isolated holder for java.nio.file / Guava MoreFiles calls that only
// run on API >= 26 (Build.VERSION_CODES.O). Keeping them in a separate class guarantees that the
// main FileUtils class has no reference to java.nio.file.* classes (absent on API 17/Dalvik).
// Only called after an explicit SDK_INT >= O check in FileUtils.

package com.termux.shared.file;

import android.os.Build;

import androidx.annotation.RequiresApi;

import com.google.common.io.MoreFiles;
import com.google.common.io.RecursiveDeleteOption;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.StandardCopyOption;

@RequiresApi(api = Build.VERSION_CODES.O)
final class FileUtilsApi26 {

    private FileUtilsApi26() { }

    static void copyFile(File srcFile, File destFile) throws IOException {
        Files.copy(srcFile.toPath(), destFile.toPath(), LinkOption.NOFOLLOW_LINKS, StandardCopyOption.REPLACE_EXISTING);
    }

    //noinspection UnstableApiUsage
    static void deleteRecursively(File file) throws IOException {
        MoreFiles.deleteRecursively(file.toPath(), RecursiveDeleteOption.ALLOW_INSECURE);
    }

    //noinspection UnstableApiUsage
    static void deleteDirectoryContents(File file) throws IOException {
        MoreFiles.deleteDirectoryContents(file.toPath(), RecursiveDeleteOption.ALLOW_INSECURE);
    }

}
