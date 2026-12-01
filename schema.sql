-- ============================================================
-- SECURE PORTAL - Database schema
-- ============================================================
-- Import this once via phpMyAdmin (Import tab) or the command line:
--   mysql -u root -p < schema.sql
-- (XAMPP's default MySQL user is "root" with an EMPTY password.)
-- ============================================================

CREATE DATABASE IF NOT EXISTS secure_portal_demo;
USE secure_portal_demo;

-- -------------------------------------------------------------
-- [SECURITY PLANNING] "users" is our core INFORMATION ASSET.
-- It holds credentials (password_hash), personal data
-- (contact_encrypted), and the ROLE that drives every access
-- decision in this app (Role-Based Access Control).
-- -------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) UNIQUE NOT NULL,

    -- [SECURITY CONTROLS] One-way HASH, never the real password.
    -- Produced by PHP's password_hash(), see includes/auth.php.
    password_hash VARCHAR(255) NOT NULL,

    -- [SECURITY PLANNING] Core user roles identified during planning:
    -- admin   = manages accounts, views audit trail & risk reports
    -- staff   = handles day-to-day records, no account management
    -- customer = views/edits only their own profile
    role ENUM('admin', 'staff', 'customer') NOT NULL DEFAULT 'customer',

    -- [SECURITY CONTROLS] Reversible ENCRYPTION (not hashing) for data
    -- we must be able to read back and show the user later, e.g. a
    -- contact number. Encrypted/decrypted in includes/crypto.php.
    contact_encrypted TEXT NULL,

    -- [RISK ASSESSMENT] Supports the brute-force MITIGATION control:
    -- track failed logins and temporarily lock the account.
    failed_attempts INT NOT NULL DEFAULT 0,
    locked_until DATETIME NULL,

    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- -------------------------------------------------------------
-- [AUDIT TRAIL & LOG ANALYSIS] Every security-relevant event in
-- the app writes ONE row here. This table IS the audit trail that
-- audit_log.php displays and risk_report.php analyzes.
-- -------------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_log (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) NOT NULL,       -- who (or attempted username)
    action VARCHAR(50) NOT NULL,         -- what: LOGIN, LOGOUT, VIEW_PROFILE, VIEW_AUDIT_LOG, ACCOUNT_LOCKED...
    result VARCHAR(20) NOT NULL,         -- SUCCESS / FAILED / DENIED
    details VARCHAR(255) NULL,           -- extra context (e.g. "bad_password")
    ip_address VARCHAR(45) NOT NULL,     -- where from
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP  -- when
);

-- No sample rows are seeded here on purpose: run seed_admin.php once
-- after setup to create the first admin account through password_hash(),
-- the same code path every other account will go through.
