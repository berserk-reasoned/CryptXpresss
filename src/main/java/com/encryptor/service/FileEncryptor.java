package com.encryptor.service;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Arrays;

/**
 * Streaming AEAD file encryptor/decryptor using Java 17 standard JCA algorithms.
 *
 * File format (CRXP v1):
 *   [0..3]   4-byte magic: "CRXP"
 *   [4]      1-byte version: 0x01
 *   [5]      1-byte algorithm ID (1 = AES-256-GCM, 2 = ChaCha20-Poly1305)
 *   [6..17]  12-byte random nonce
 *   [18..]   Authenticated ciphertext + 128-bit tag (18-byte header bound as AAD)
 */
public class FileEncryptor {

    public enum Algorithm {
        AES_256_GCM((byte) 1, "AES-256-GCM", "AES", "AES/GCM/NoPadding", 256),
        CHACHA20_POLY1305((byte) 2, "ChaCha20-Poly1305", "ChaCha20", "ChaCha20-Poly1305", 256);

        public final byte id;
        public final String displayName;
        public final String keyAlg;
        public final String transformation;
        public final int keyBits;

        Algorithm(byte id, String displayName, String keyAlg, String transformation, int keyBits) {
            this.id = id;
            this.displayName = displayName;
            this.keyAlg = keyAlg;
            this.transformation = transformation;
            this.keyBits = keyBits;
        }

        public static Algorithm fromId(byte id) {
            for (Algorithm alg : values()) {
                if (alg.id == id) {
                    return alg;
                }
            }
            throw new IllegalArgumentException("Unsupported algorithm ID: " + id);
        }

        @Override
        public String toString() {
            return displayName;
        }
    }

    private static final byte[] MAGIC = "CRXP".getBytes(StandardCharsets.US_ASCII);
    private static final byte FORMAT_VERSION = 1;
    private static final int NONCE_LEN = 12;
    private static final int HEADER_LEN = MAGIC.length + 1 + 1 + NONCE_LEN; // 18 bytes
    private static final int BUFFER_SIZE = 64 * 1024;

    public String generateBase64Key(Algorithm algorithm) throws GeneralSecurityException {
        KeyGenerator keyGen = KeyGenerator.getInstance(algorithm.keyAlg);
        keyGen.init(algorithm.keyBits, CryptoUtils.SECURE_RANDOM);
        byte[] raw = keyGen.generateKey().getEncoded();
        try {
            return CryptoUtils.encodeBase64(raw);
        } finally {
            CryptoUtils.wipe(raw);
        }
    }

    public Algorithm peekAlgorithm(Path inputFile) throws IOException {
        validateInputFile(inputFile);
        try (InputStream in = Files.newInputStream(inputFile)) {
            byte[] header = in.readNBytes(HEADER_LEN);
            validateHeader(header);
            return Algorithm.fromId(header[5]);
        }
    }

    public Path encrypt(Path inputFile, Algorithm algorithm, String base64Key)
            throws IOException, GeneralSecurityException {
        validateInputFile(inputFile);
        byte[] keyBytes = decodeAndValidateKey(base64Key, algorithm);
        Path outputFile = resolveEncryptedPath(inputFile);
        boolean success = false;

        try {
            byte[] nonce = CryptoUtils.generateRandomBytes(NONCE_LEN);
            byte[] header = buildHeader(algorithm.id, nonce);
            Cipher cipher = initCipher(Cipher.ENCRYPT_MODE, algorithm, keyBytes, nonce, header);

            try (InputStream in = Files.newInputStream(inputFile);
                 OutputStream out = Files.newOutputStream(outputFile)) {
                out.write(header);
                streamCipher(in, out, cipher);
            }
            success = true;
            return outputFile;
        } finally {
            CryptoUtils.wipe(keyBytes);
            if (!success) {
                Files.deleteIfExists(outputFile);
            }
        }
    }

    public Path decrypt(Path inputFile, String base64Key)
            throws IOException, GeneralSecurityException {
        validateInputFile(inputFile);
        Path outputFile = resolveDecryptedPath(inputFile);
        byte[] keyBytes = null;
        boolean success = false;

        try (InputStream in = Files.newInputStream(inputFile)) {
            byte[] header = in.readNBytes(HEADER_LEN);
            validateHeader(header);

            Algorithm algorithm = Algorithm.fromId(header[5]);
            byte[] nonce = Arrays.copyOfRange(header, 6, HEADER_LEN);
            keyBytes = decodeAndValidateKey(base64Key, algorithm);

            Cipher cipher = initCipher(Cipher.DECRYPT_MODE, algorithm, keyBytes, nonce, header);

            try (OutputStream out = Files.newOutputStream(outputFile)) {
                streamCipher(in, out, cipher);
            }
            success = true;
            return outputFile;
        } finally {
            CryptoUtils.wipe(keyBytes);
            if (!success) {
                Files.deleteIfExists(outputFile);
            }
        }
    }

    private static void validateInputFile(Path inputFile) throws IOException {
        if (inputFile == null || !Files.isRegularFile(inputFile) || !Files.isReadable(inputFile)) {
            throw new IOException("Input path is not a readable regular file: " + inputFile);
        }
    }

    private static void validateHeader(byte[] header) {
        if (header.length < HEADER_LEN || !Arrays.equals(header, 0, 4, MAGIC, 0, 4)) {
            throw new IllegalArgumentException(
                    "Invalid or corrupted CryptXpress file header (expected CRXP v1 format).");
        }
        if (header[4] != FORMAT_VERSION) {
            throw new IllegalArgumentException("Unsupported CryptXpress format version: " + header[4]);
        }
    }

    private static Cipher initCipher(int mode, Algorithm alg, byte[] keyBytes, byte[] nonce, byte[] aad)
            throws GeneralSecurityException {
        SecretKey key = new SecretKeySpec(keyBytes, alg.keyAlg);
        AlgorithmParameterSpec spec = (alg == Algorithm.AES_256_GCM)
                ? new GCMParameterSpec(128, nonce)
                : new IvParameterSpec(nonce);
        Cipher cipher = Cipher.getInstance(alg.transformation);
        cipher.init(mode, key, spec);
        cipher.updateAAD(aad);
        return cipher;
    }

    private static void streamCipher(InputStream in, OutputStream out, Cipher cipher)
            throws IOException, GeneralSecurityException {
        byte[] buffer = new byte[BUFFER_SIZE];
        int bytesRead;
        while ((bytesRead = in.read(buffer)) != -1) {
            byte[] chunk = cipher.update(buffer, 0, bytesRead);
            if (chunk != null) {
                out.write(chunk);
            }
        }
        byte[] finalBlock = cipher.doFinal();
        if (finalBlock != null) {
            out.write(finalBlock);
        }
    }

    private static byte[] buildHeader(byte algId, byte[] nonce) {
        byte[] header = new byte[HEADER_LEN];
        System.arraycopy(MAGIC, 0, header, 0, MAGIC.length);
        header[4] = FORMAT_VERSION;
        header[5] = algId;
        System.arraycopy(nonce, 0, header, 6, NONCE_LEN);
        return header;
    }

    private static byte[] decodeAndValidateKey(String base64Key, Algorithm alg) {
        byte[] decoded = CryptoUtils.decodeBase64(base64Key);
        int expectedBytes = alg.keyBits / 8;
        if (decoded.length != expectedBytes) {
            CryptoUtils.wipe(decoded);
            throw new IllegalArgumentException(
                    "Invalid key length: expected " + expectedBytes + " bytes for " + alg.displayName);
        }
        return decoded;
    }

    private static Path resolveEncryptedPath(Path input) {
        String name = input.getFileName().toString();
        Path candidate = input.resolveSibling(name + ".cryptx");
        int counter = 1;
        while (Files.exists(candidate)) {
            candidate = input.resolveSibling(name + "_" + counter++ + ".cryptx");
        }
        return candidate;
    }

    private static Path resolveDecryptedPath(Path input) {
        String name = input.getFileName().toString();
        String base = name.endsWith(".cryptx")
                ? name.substring(0, name.length() - ".cryptx".length())
                : name + ".decrypted";
        Path candidate = input.resolveSibling(base);
        int counter = 1;
        while (Files.exists(candidate)) {
            candidate = input.resolveSibling("decrypted_" + counter++ + "_" + base);
        }
        return candidate;
    }
}
