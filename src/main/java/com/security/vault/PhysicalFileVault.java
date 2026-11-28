package com.security.vault;

import javax.crypto.Cipher;
import javax.crypto.CipherInputStream;
import javax.crypto.CipherOutputStream;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;

public class PhysicalFileVault {

    private static final String ALGORITHM = "AES/GCM/NoPadding";
    private static final int BUFFER_SIZE = 4096; // 4KB memory budget
    private static final int IV_LENGTH_BYTES = 12;
    private static final int TAG_LENGTH_BITS = 128;

    // DEFENSE 1: Hard ceiling (100 MB) to stop Disk Exhaustion / DoS attacks
    private static final long MAX_FILE_SIZE_BYTES = 100L * 1024 * 1024;

    /**
     * DEFENSE 2: Prevents Path Traversal attacks (e.g., "../../Windows/System32/evil.exe").
     * Strips all directory navigation symbols and forces the file safely inside the vault folder.
     */
    public Path resolveSafeVaultPath(Path vaultDirectory, String untrustedFilename) {
        if (untrustedFilename == null || untrustedFilename.isBlank()) {
            throw new SecurityException("[SECURITY ALERT] Blank or null filename rejected.");
        }
        // Extract ONLY the base filename, discarding any "../" jumps
        Path cleanFilename = Path.of(untrustedFilename).getFileName();
        Path resolvedPath = vaultDirectory.resolve(cleanFilename).normalize();

        // Double-check that the final path is strictly inside our vault folder
        if (!resolvedPath.startsWith(vaultDirectory.normalize())) {
            throw new SecurityException("[CRITICAL ALERT] Path Traversal exploit blocked: " + untrustedFilename);
        }
        return resolvedPath;
    }

    /**
     * Reads a physical file in 4KB chunks, enforces size limits, calculates SHA-256,
     * and writes an AES-256-GCM encrypted copy (.enc) to the vault.
     */
    public String lockFileToVault(File sourceFile, File destinationVaultFile, SecretKey key) throws Exception {
        if (sourceFile == null || !sourceFile.exists()) {
            throw new IllegalArgumentException("[SECURITY ERROR] Source file does not exist on disk.");
        }

        byte[] iv = new byte[IV_LENGTH_BYTES];
        new SecureRandom().nextBytes(iv);

        Cipher cipher = Cipher.getInstance(ALGORITHM);
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_LENGTH_BITS, iv));

        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        long totalBytesProcessed = 0;

        try (FileInputStream fileIn = new FileInputStream(sourceFile);
             FileOutputStream fileOut = new FileOutputStream(destinationVaultFile)) {

            fileOut.write(iv);

            try (CipherOutputStream cipherOut = new CipherOutputStream(fileOut, cipher)) {
                byte[] buffer = new byte[BUFFER_SIZE];
                int bytesRead;

                while ((bytesRead = fileIn.read(buffer)) != -1) {
                    totalBytesProcessed += bytesRead;

                    // Abort immediately if the stream exceeds our 100MB safety limit
                    if (totalBytesProcessed > MAX_FILE_SIZE_BYTES) {
                        throw new SecurityException("[CRITICAL ALERT] Disk DoS Attack Blocked: File exceeds 100MB limit.");
                    }

                    sha256.update(buffer, 0, bytesRead);
                    cipherOut.write(buffer, 0, bytesRead);
                }
            }
        }

        return bytesToHex(sha256.digest());
    }

    /**
     * Unlocks an .enc file and simultaneously computes the SHA-256 hash of the restored file
     * so we can mathematically prove zero bytes were lost or altered.
     */
    public String unlockAndVerifyFile(File encryptedVaultFile, File restoredOutputFile, SecretKey key) throws Exception {
        MessageDigest restoredSha256 = MessageDigest.getInstance("SHA-256");

        try (FileInputStream fileIn = new FileInputStream(encryptedVaultFile)) {
            byte[] iv = new byte[IV_LENGTH_BYTES];
            if (fileIn.read(iv) != IV_LENGTH_BYTES) {
                throw new SecurityException("[CRITICAL ALERT] Corrupted vault header: Missing IV.");
            }

            Cipher cipher = Cipher.getInstance(ALGORITHM);
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_LENGTH_BITS, iv));

            try (CipherInputStream cipherIn = new CipherInputStream(fileIn, cipher);
                 FileOutputStream fileOut = new FileOutputStream(restoredOutputFile)) {

                byte[] buffer = new byte[BUFFER_SIZE];
                int bytesRead;
                while ((bytesRead = cipherIn.read(buffer)) != -1) {
                    restoredSha256.update(buffer, 0, bytesRead);
                    fileOut.write(buffer, 0, bytesRead);
                }
            }
        }

        return bytesToHex(restoredSha256.digest());
    }

    private String bytesToHex(byte[] hashBytes) {
        StringBuilder hexString = new StringBuilder(2 * hashBytes.length);
        for (byte b : hashBytes) {
            String hex = Integer.toHexString(0xff & b);
            if (hex.length() == 1) hexString.append('0');
            hexString.append(hex);
        }
        return hexString.toString();
    }

    public static void main(String[] args) {
        System.out.println("=== LAUNCHING HARDENED DISK VAULT & INTEGRITY AUDIT ===\n");

        try {
            Path vaultDir = Path.of("vault_storage");
            Files.createDirectories(vaultDir);
            PhysicalFileVault vault = new PhysicalFileVault();

            // 1. Test Path Traversal Defense against a simulated hacker filename
            String hackerUploadName = "../../../../Windows/System32/malicious_override.enc";
            Path sanitizedPath = vault.resolveSafeVaultPath(vaultDir, hackerUploadName);
            System.out.println("[DEFENSE VERIFIED] Hacker path '" + hackerUploadName + "' neutralized to: " + sanitizedPath);

            // 2. Create sample mission file
            File rawSampleFile = vaultDir.resolve("tactical_capture_log.txt").toFile();
            String sampleContent = "OPERATION: OVERWATCH\nOPERATOR: BRADLEY\nTELEMETRY: AV1_60FPS_CAPTURE_VERIFIED\n";
            Files.writeString(rawSampleFile.toPath(), sampleContent, StandardCharsets.UTF_8);

            File lockedVaultFile = vaultDir.resolve("tactical_capture_log.enc").toFile();
            File restoredFile = vaultDir.resolve("RESTORED_tactical_capture_log.txt").toFile();

            KeyGenerator keyGen = KeyGenerator.getInstance("AES");
            keyGen.init(256, new SecureRandom());
            SecretKey masterKey = keyGen.generateKey();

            // 3. Lock file and capture Original SHA-256
            String originalHash = vault.lockFileToVault(rawSampleFile, lockedVaultFile, masterKey);
            System.out.println("\n[VAULT LOCKED] Original SHA-256: " + originalHash);

            // 4. Unlock file and capture Restored SHA-256
            String restoredHash = vault.unlockAndVerifyFile(lockedVaultFile, restoredFile, masterKey);
            System.out.println("[VAULT UNLOCKED] Restored SHA-256: " + restoredHash);

            // 5. Compare both hashes to prove bit-for-bit accuracy
            if (originalHash.equals(restoredHash)) {
                System.out.println("\n[AUDIT PASSED] Hashes match 100%! Zero data corruption during encryption/decryption.");
            } else {
                System.err.println("\n[AUDIT FAILED] Restored file hash does not match original!");
            }

        } catch (Exception e) {
            System.err.println("[VAULT ERROR] Operation aborted: " + e.getMessage());
            e.printStackTrace();
        }
    }
}
