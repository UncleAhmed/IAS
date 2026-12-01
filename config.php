<?php
/**
 * config.php
 * ============================================================
 * Central configuration: database credentials + the encryption
 * key used across the whole app. Every other file includes this
 * one first.
 *
 * [SECURITY PLANNING] In a real deployment these values are
 * ASSETS in their own right (they unlock everything else) and
 * belong in environment variables or a .env file OUTSIDE the web
 * root - never committed to source control. 
 * ============================================================
 */

// ---- XAMPP default MySQL connection values ----
define('DB_HOST', 'localhost');
define('DB_NAME', 'secure_portal_demo');
define('DB_USER', 'root');
define('DB_PASS', '');        // XAMPP's default root password is empty

// ---- [SECURITY CONTROLS] Encryption key for reversible data ----
// This is a 32-byte (256-bit) key for AES-256-CBC, used by
// includes/crypto.php to encrypt/decrypt fields like contact_encrypted.
// A hashed password (password_hash) is ONE-WAY and can never be
// decrypted; this key is for data we DO need to read back later.
define('ENCRYPTION_KEY', 'ChangeThisTo32CharsForClassDemo!');

// Every page that needs session data (who's logged in, their role)
// includes config.php first, so start the session here, once.
if (session_status() === PHP_SESSION_NONE) {
    session_start();
}
