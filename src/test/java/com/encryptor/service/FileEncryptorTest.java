package com.encryptor.service;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.crypto.AEADBadTagException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;

import static org.junit.jupiter.api.Assertions.*;

class FileEncryptorTest {

    private final FileEncryptor encryptor = new FileEncryptor();

    @Test
    void aesGcmRoundTripPreservesContentAndDirectory(@TempDir Path tempDir) throws Exception {
        Path original = tempDir.resolve("sample.txt");
        byte[] content = "CryptXpress AEAD test payload".getBytes(StandardCharsets.UTF_8);
        Files.write(original, content);

        String key = encryptor.generateBase64Key(FileEncryptor.Algorithm.AES_256_GCM);
        Path encrypted = encryptor.encrypt(original, FileEncryptor.Algorithm.AES_256_GCM, key);

        assertEquals(tempDir, encrypted.getParent());
        assertTrue(encrypted.getFileName().toString().endsWith(".cryptx"));

        Files.delete(original);
        Path decrypted = encryptor.decrypt(encrypted, key);

        assertEquals(tempDir, decrypted.getParent());
        assertEquals("sample.txt", decrypted.getFileName().toString());
        assertArrayEquals(content, Files.readAllBytes(decrypted));
    }

    @Test
    void chacha20Poly1305StreamingLargeFileRoundTrip(@TempDir Path tempDir) throws Exception {
        Path original = tempDir.resolve("large.bin");
        byte[] content = new byte[256 * 1024 + 137]; // Multi-chunk (> 64 KB buffer)
        new SecureRandom().nextBytes(content);
        Files.write(original, content);

        String key = encryptor.generateBase64Key(FileEncryptor.Algorithm.CHACHA20_POLY1305);
        Path encrypted = encryptor.encrypt(original, FileEncryptor.Algorithm.CHACHA20_POLY1305, key);

        Files.delete(original);
        Path decrypted = encryptor.decrypt(encrypted, key);

        assertArrayEquals(content, Files.readAllBytes(decrypted));
    }

    @Test
    void dotfileRoundTripPreservesName(@TempDir Path tempDir) throws Exception {
        Path original = tempDir.resolve(".env");
        Files.writeString(original, "SECRET=12345");

        String key = encryptor.generateBase64Key(FileEncryptor.Algorithm.AES_256_GCM);
        Path encrypted = encryptor.encrypt(original, FileEncryptor.Algorithm.AES_256_GCM, key);
        Files.delete(original);

        Path decrypted = encryptor.decrypt(encrypted, key);
        assertEquals(".env", decrypted.getFileName().toString());
        assertEquals("SECRET=12345", Files.readString(decrypted));
    }

    @Test
    void tamperedCiphertextFailsAuthenticationAndCleansUpOutput(@TempDir Path tempDir) throws Exception {
        Path original = tempDir.resolve("integrity.txt");
        Files.writeString(original, "Do not tamper with this file.");

        String key = encryptor.generateBase64Key(FileEncryptor.Algorithm.AES_256_GCM);
        Path encrypted = encryptor.encrypt(original, FileEncryptor.Algorithm.AES_256_GCM, key);
        Files.delete(original);

        byte[] data = Files.readAllBytes(encrypted);
        data[data.length - 1] ^= 0x01; // Flip 1 bit in auth tag / ciphertext
        Files.write(encrypted, data);

        assertThrows(AEADBadTagException.class, () -> encryptor.decrypt(encrypted, key));
        assertFalse(Files.exists(tempDir.resolve("integrity.txt")),
                "Partial decrypted output must be deleted on authentication failure");
    }

    @Test
    void wrongKeyFailsDecryption(@TempDir Path tempDir) throws Exception {
        Path original = tempDir.resolve("secret.txt");
        Files.writeString(original, "Top secret");

        String key1 = encryptor.generateBase64Key(FileEncryptor.Algorithm.AES_256_GCM);
        String key2 = encryptor.generateBase64Key(FileEncryptor.Algorithm.AES_256_GCM);
        Path encrypted = encryptor.encrypt(original, FileEncryptor.Algorithm.AES_256_GCM, key1);
        Files.delete(original);

        assertThrows(AEADBadTagException.class, () -> encryptor.decrypt(encrypted, key2));
        assertFalse(Files.exists(tempDir.resolve("secret.txt")));
    }

    @Test
    void invalidHeaderIsRejected(@TempDir Path tempDir) throws Exception {
        Path bogus = tempDir.resolve("not_encrypted.cryptx");
        Files.writeString(bogus, "This is not a valid CRXP file.");

        String key = encryptor.generateBase64Key(FileEncryptor.Algorithm.AES_256_GCM);
        assertThrows(IllegalArgumentException.class, () -> encryptor.decrypt(bogus, key));
    }
}
