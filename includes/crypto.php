<?php
/**
 * includes/crypto.php
 * ============================================================
 * [SECURITY CONTROLS] Reversible ENCRYPTION / DECRYPTION helpers,
 * used for data we must show back to the user later (e.g. a
 * contact number) — the opposite job from password hashing,
 * which is one-way and can never be reversed.
 *
 * Discuss with students: hashing (passwords) vs. encryption
 * (everything else sensitive-but-needed) are NOT interchangeable.
 * Using the wrong one for the wrong field is a common real-world
 * mistake (e.g. "encrypting" a password so it CAN be recovered,
 * which defeats the point of hashing it in the first place).
 * ============================================================
 */

const CIPHER_METHOD = 'aes-256-cbc';

/**
 * Encrypt a plain-text string. Returns a base64 string that safely
 * stores in a TEXT column, with the random IV packed in front of it
 * (the IV isn't secret — it just has to be unique per encryption and
 * available again at decrypt time).
 */
function encrypt_data(string $plaintext): string
{
    $iv_length = openssl_cipher_iv_length(CIPHER_METHOD);
    $iv = openssl_random_pseudo_bytes($iv_length);

    $ciphertext = openssl_encrypt(
        $plaintext,
        CIPHER_METHOD,
        ENCRYPTION_KEY,
        OPENSSL_RAW_DATA,
        $iv
    );

    // Pack IV + ciphertext together so decrypt_data() can pull the IV
    // back out; base64 so it's safe to store as plain text in MySQL.
    return base64_encode($iv . $ciphertext);
}

/**
 * Reverse encrypt_data(). Returns the original plain text, or an
 * empty string if $encoded is empty/invalid (e.g. nothing was saved yet).
 */
function decrypt_data(?string $encoded): string
{
    if (empty($encoded)) {
        return '';
    }

    $raw = base64_decode($encoded);
    $iv_length = openssl_cipher_iv_length(CIPHER_METHOD);
    $iv = substr($raw, 0, $iv_length);
    $ciphertext = substr($raw, $iv_length);

    $plaintext = openssl_decrypt(
        $ciphertext,
        CIPHER_METHOD,
        ENCRYPTION_KEY,
        OPENSSL_RAW_DATA,
        $iv
    );

    return $plaintext === false ? '' : $plaintext;
}
