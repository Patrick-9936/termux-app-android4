package com.termux.shared.file.filesystem;

import com.termux.terminal.OsCompat;

import java.io.FileDescriptor;
import java.io.IOException;

// Android 4.2.2 (API 17) port: uses OsCompat (JNI stat/lstat/fstat) instead of android.system.Os (API 21+).
public class NativeDispatcher {

    public static void stat(String filePath, FileAttributes fileAttributes) throws IOException {
        validateFileExistence(filePath);

        try {
            fileAttributes.loadFromStatArray(OsCompat.stat(filePath, true));
        } catch (IOException e) {
            throw new IOException("Failed to run stat() on file at path \"" + filePath + "\": " + e.getMessage());
        }
    }

    public static void lstat(String filePath, FileAttributes fileAttributes) throws IOException {
        validateFileExistence(filePath);

        try {
            fileAttributes.loadFromStatArray(OsCompat.stat(filePath, false));
        } catch (IOException e) {
            throw new IOException("Failed to run lstat() on file at path \"" + filePath + "\": " + e.getMessage());
        }
    }

    public static void fstat(FileDescriptor fileDescriptor, FileAttributes fileAttributes) throws IOException {
        validateFileDescriptor(fileDescriptor);

        try {
            fileAttributes.loadFromStatArray(OsCompat.fstat(fileDescriptor));
        } catch (IOException e) {
            throw new IOException("Failed to run fstat() on file descriptor \"" + fileDescriptor.toString() + "\": " + e.getMessage());
        }
    }

    public static void validateFileExistence(String filePath) throws IOException {
        if (filePath == null || filePath.isEmpty()) throw new IOException("The path is null or empty");

        //if (!new File(filePath).exists())
        //    throw new IOException("No such file or directory: \"" + filePath + "\"");
    }

    public static void validateFileDescriptor(FileDescriptor fileDescriptor) throws IOException {
        if (fileDescriptor == null) throw new IOException("The file descriptor is null");

        if (!fileDescriptor.valid())
            throw new IOException("No such file descriptor: \"" + fileDescriptor.toString() + "\"");
    }

}
