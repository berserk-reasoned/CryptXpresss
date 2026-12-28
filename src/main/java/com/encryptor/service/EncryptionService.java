package com.encryptor.service;

import com.encryptor.util.DatabaseConnection;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Properties;

/**
 * High-level orchestration service wrapping {@link FileEncryptor} with file-size policy checks.
 */
public class EncryptionService {

    public static final long DEFAULT_MAX_FILE_SIZE_BYTES = 104_857_600L; // 100 MB

    private final FileEncryptor fileEncryptor;
    private final long maxFileSizeBytes;

    public EncryptionService() {
        this(new FileEncryptor(), loadMaxFileSizeBytes());
    }

    public EncryptionService(FileEncryptor fileEncryptor, long maxFileSizeBytes) {
        this.fileEncryptor = fileEncryptor;
        this.maxFileSizeBytes = maxFileSizeBytes;
    }

    public static class CryptoException extends Exception {
        public CryptoException(String message) {
            super(message);
        }

        public CryptoException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    public record EncryptionResult(Path outputPath, String base64Key, FileEncryptor.Algorithm algorithm) {
    }

    public EncryptionResult encryptFile(Path inputFile, FileEncryptor.Algorithm algorithm) throws CryptoException {
        validateFile(inputFile);
        try {
            String base64Key = fileEncryptor.generateBase64Key(algorithm);
            Path outputPath = fileEncryptor.encrypt(inputFile, algorithm, base64Key);
            return new EncryptionResult(outputPath, base64Key, algorithm);
        } catch (IOException | GeneralSecurityException | IllegalArgumentException e) {
            throw new CryptoException("Encryption failed: " + e.getMessage(), e);
        }
    }

    public Path decryptFile(Path inputFile, String base64Key) throws CryptoException {
        validateFile(inputFile);
        try {
            return fileEncryptor.decrypt(inputFile, base64Key);
        } catch (IOException | GeneralSecurityException | IllegalArgumentException e) {
            throw new CryptoException("Decryption failed: " + e.getMessage(), e);
        }
    }

    public String detectAlgorithmName(Path inputFile) {
        try {
            return fileEncryptor.peekAlgorithm(inputFile).displayName;
        } catch (IOException | IllegalArgumentException e) {
            return "UNKNOWN";
        }
    }

    public long getMaxFileSizeBytes() {
        return maxFileSizeBytes;
    }

    private void validateFile(Path file) throws CryptoException {
        if (file == null || !Files.isRegularFile(file) || !Files.isReadable(file)) {
            throw new CryptoException("Please select a readable regular file.");
        }
        try {
            long size = Files.size(file);
            if (size > maxFileSizeBytes) {
                throw new CryptoException(
                        String.format("File exceeds maximum allowed size (%d MB).", maxFileSizeBytes / (1024 * 1024)));
            }
        } catch (IOException e) {
            throw new CryptoException("Could not determine file size: " + e.getMessage(), e);
        }
    }

    public static long loadMaxFileSizeBytes() {
        Properties props = DatabaseConnection.loadProperties();
        String raw = props.getProperty("app.max_file_size");
        if (raw == null || raw.isBlank()) {
            return DEFAULT_MAX_FILE_SIZE_BYTES;
        }
        try {
            long parsed = Long.parseLong(raw.trim());
            return parsed > 0 ? parsed : DEFAULT_MAX_FILE_SIZE_BYTES;
        } catch (NumberFormatException e) {
            return DEFAULT_MAX_FILE_SIZE_BYTES;
        }
    }
}
