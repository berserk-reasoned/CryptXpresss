package com.encryptor.model;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;

/**
 * Immutable model representing a single encryption or decryption operation log entry.
 */
public record OperationRecord(
        Long id,
        OperationType operationType,
        String fileName,
        String originalPath,
        long fileSize,
        String encryptionMethod,
        OperationStatus status,
        String errorMessage,
        LocalDateTime timestamp
) {

    public enum OperationType {
        ENCRYPT,
        DECRYPT
    }

    public enum OperationStatus {
        SUCCESS,
        FAILED
    }

    private static final Logger LOGGER = LoggerFactory.getLogger(OperationRecord.class);

    public static OperationRecord encrypt(
            Path filePath, String encryptionMethod, OperationStatus status, String errorMessage) {
        return fromPath(OperationType.ENCRYPT, filePath, encryptionMethod, status, errorMessage);
    }

    public static OperationRecord decrypt(
            Path filePath, String encryptionMethod, OperationStatus status, String errorMessage) {
        return fromPath(OperationType.DECRYPT, filePath, encryptionMethod, status, errorMessage);
    }

    private static OperationRecord fromPath(
            OperationType type, Path filePath, String encryptionMethod, OperationStatus status, String errorMessage) {
        String safeName = "unknown";
        String safePath = "";
        long size = 0L;

        if (filePath != null) {
            Path namePart = filePath.getFileName();
            safeName = (namePart != null) ? namePart.toString() : filePath.toString();
            safePath = filePath.toAbsolutePath().toString();
            try {
                if (Files.isRegularFile(filePath)) {
                    size = Files.size(filePath);
                }
            } catch (IOException e) {
                LOGGER.warn("Could not read file size for {}: {}", filePath, e.getMessage());
            }
        }

        String safeMethod = (encryptionMethod == null || encryptionMethod.isBlank())
                ? "UNKNOWN"
                : encryptionMethod;

        return new OperationRecord(
                null,
                type,
                safeName,
                safePath,
                Math.max(0L, size),
                safeMethod,
                status,
                errorMessage,
                LocalDateTime.now()
        );
    }

    public boolean isValid() {
        return operationType != null
                && status != null
                && fileName != null && !fileName.isBlank()
                && originalPath != null && !originalPath.isBlank()
                && encryptionMethod != null && !encryptionMethod.isBlank()
                && fileSize >= 0L;
    }
}
