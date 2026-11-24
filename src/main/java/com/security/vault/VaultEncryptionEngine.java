package com.security.vault;


import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;

public class VaultEncryptionEngine {

    // Modern enterprise standard: AES with Galois/Counter Mode (GCM)
    private static final String ALGORITHM = "AES/GCM/NoPadding";
    private static final int Key_SIZE_BITS = 256;
    private static final int IV_LENGTH_BYTES = 12; // 96-bit Initialization Vector (GCM standard)
    private static final int TAG_LENGTH_BITS = 128; // 128-bit authentication tag

    /**
     * Generates a brand-new, cryptographically strong 256-bit AES key in memory.
     */
    public SecretKey generateMasterKey() throws Exception {
        KeyGenerator keyGen = KeyGenerator.getInstance("AES");
        keyGen.init(Key_SIZE_BITS, new SecureRandom());
        return keyGen.generateKey();
    }

    /**
     * Encrypts raw plaintext data using AES-256-GCM.
     * Combines a random Initialization Vector (IV) with the scrambled bytes so identical
     * files never produce the same encrypted output.
     */
    public String encryptData(String plainText, SecretKey key) throws Exception {
        // 1. Generate a random Initialization Vector (IV) so every encryption is unique
        byte[] iv = new byte[IV_LENGTH_BYTES];
        new SecureRandom().nextBytes(iv);

        // 2. Initialize the Cipher engine in ENCRYPT_MODE
        Cipher cipher = Cipher.getInstance(ALGORITHM);
        GCMParameterSpec parameterSpec = new GCMParameterSpec(TAG_LENGTH_BITS, iv);
        cipher.init(Cipher.ENCRYPT_MODE, key, parameterSpec);

        // 3. Scramble the raw bytes
        byte[] cipherText = cipher.doFinal(plainText.getBytes(StandardCharsets.UTF_8));

        // 4. Pack the IV and the scrambled bytes together so we know how to unlock it later
        byte[] encryptedPayload = new byte[iv.length + cipherText.length];
        System.arraycopy(iv, 0, encryptedPayload, 0, iv.length);
        System.arraycopy(cipherText, 0, encryptedPayload, iv.length, cipherText.length);

        // 5. Convert to Base64 text so it can be safely printed or saved in a database
        return Base64.getEncoder().encodeToString(encryptedPayload);
    }


    /**
     * Unlocks Base64 encrypted data back into readable plaintext using the exact same key.
     */
    public String decryptData(String encryptedBase64, SecretKey key) throws Exception {
        // 1. Decode the Base64 text back into raw bytes
        byte[] decodedPayload = Base64.getDecoder().decode(encryptedBase64);

        // 2. Extract the 12-byte IV from the front of the payload
        byte[] iv = new byte[IV_LENGTH_BYTES];
        System.arraycopy(decodedPayload, 0, iv, 0, iv.length);

        // 3. Extract the actual scrambled data from the rest of the payload
        int cipherTextLength = decodedPayload.length - IV_LENGTH_BYTES;
        byte[] cipherText = new byte[cipherTextLength];
        System.arraycopy(decodedPayload, IV_LENGTH_BYTES, cipherText, 0, cipherTextLength);

        // 4. Initialize the Cipher engine in DECRYPT_MODE using the extracted IV
        Cipher cipher = Cipher.getInstance(ALGORITHM);
        GCMParameterSpec parameterSpec = new GCMParameterSpec(TAG_LENGTH_BITS, iv);
        cipher.init(Cipher.DECRYPT_MODE, key, parameterSpec);

        // 5. Unscramble the bytes back into original text and RETURN IT
        byte[] decryptedBytes = cipher.doFinal(cipherText);
        return new String(decryptedBytes, StandardCharsets.UTF_8);

    }

    public static void main(String[] args) {
        System.out.println("\n=== LAUNCHING VAULT AES-256-GCM ENCRYPTION TEST ===\n");

        try {
            VaultEncryptionEngine cryptoEngine = new VaultEncryptionEngine();


            // Step 1: Generate our 256-bit secret key
            SecretKey vaultKeyTest1 = cryptoEngine.generateMasterKey();
            System.out.println("[Key Manager] 256-bit AES Master Key generated in RAM.");

            // Step 2: Simulate sensitive tactical metadata
            String sensitiveMetadata = "ASSET_ID: R6_CLIP_09 | USER: BRADLEY | STATUS: CLASSIFIED";
            System.out.println("\n1. Original Plaintext:\n" + sensitiveMetadata);

            // Step 3: Lock the data
            String lockedData = cryptoEngine.encryptData(sensitiveMetadata, vaultKeyTest1);
            System.out.println("\n2. Encrypted At-rest Payload (What attackers see on disk);\n" + lockedData);

            // Step 4: Unlock the data
            String unlockedData = cryptoEngine.decryptData(lockedData, vaultKeyTest1);
            System.out.println("\n3. Decrypted Plaintext (Verified Authorized Access):\n" + unlockedData);


            System.out.println("\n=== VAULT CRYPTOGRAPHY TEST COMPLETE ===");

            // Step 5: Simulate an attacker altering 1 character in the middle of the encrypted file
            System.out.println("\n4. [SECURITY TEST] Simulating Disk Tampering Attack...");
            char[] tamperedChars = lockedData.toCharArray();
            // Flip a single character near the middle of the Base64 string
            tamperedChars[25] = (tamperedChars[25] == 'A') ? 'B' : 'A';
            String tamperedPayload = new String(tamperedChars);

            // Attempt to unlock the corrupted payload (This MUST fail!)
            cryptoEngine.decryptData(tamperedPayload, vaultKeyTest1);

        } catch (javax.crypto.AEADBadTagException e) {
            System.err.println("[CRITICAL SECURITY ALERT] GCM Authentication Tag Mismatch! Encrypted payload was altered on disk. Decryption blocked.");
        } catch (Exception e) {
            System.out.println("[CRYPTO FAILURE] Encryption operation aborted: " + e.getMessage());
            e.printStackTrace();
        }

        System.out.println("\n=== VAULT CRYPTOGRAPHY TEST COMPLETE ===");
    }

}