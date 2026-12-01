# Secure Portal Demo — VS Code + XAMPP Setup Guide

A small PHP + MySQL client-server app that demonstrates, in order, all four
topics of the lesson: Security Planning, Risk Assessment, Security Controls,
and Audit Trail & Log Analysis.

Tested end-to-end (register - brute-force lockout - admin audit trail -
risk report - encrypted profile field).

## What maps to which topic

| Topic | Where to look |
|---|---|
| **Security Planning** - assets, users, requirements, roles & use cases | `schema.sql` (asset comments), `register.php` (use-case rule: only `customer` self-registers) |
| **Risk Assessment** - threat flow and how it's mitigated | `login.php` and `includes/auth.php` (read the big comment block at the top of `risk_report.php` first - it diagrams the whole flow) |
| **Security Controls** - RBAC, password hashing, encryption/decryption | `includes/auth.php` (`require_role`), `login.php`/`register.php` (`password_hash`/`password_verify`), `includes/crypto.php` + `profile.php` (`encrypt_data`/`decrypt_data`) |
| **Audit Trail & Log Analysis** - logging, then analyzing/evaluating | `includes/auth.php` (`log_event`), `audit_log.php` (raw trail), `risk_report.php` (the analyzed/evaluated report) |

## Step 1 - Install XAMPP

1. Download XAMPP for your OS from apachefriends.org and install it.
2. Open the **XAMPP Control Panel** and click **Start** next to both
   **Apache** and **MySQL**. Both rows should turn green.

## Step 2 - Put the project in htdocs

1. Locate your XAMPP installation's `htdocs` folder
   (Windows: `C:\xampp\htdocs`; macOS: `/Applications/XAMPP/htdocs`;
   Linux: `/opt/lampp/htdocs`).
2. Copy this entire `secure_portal_demo` folder into `htdocs`, so the path
   is `.../htdocs/secure_portal_demo/`.

## Step 3 - Create the database

**Option A - phpMyAdmin (easiest for students):**
1. Open `http://localhost/phpmyadmin` in a browser.
2. Click **Import**, choose `schema.sql` from this folder, and click **Go**.

**Option B - command line:**
```bash
# from a terminal where mysql is on PATH (XAMPP's "shell" / "Open Terminal")
mysql -u root < schema.sql
```


## Step 4 - Open the project in VS Code

1. Open VS Code - **File - Open Folder..** - select
   `htdocs/secure_portal_demo`.
2. (Recommended, not required) Install the **PHP Intelephense** extension
   for autocomplete and inline error-checking while reading the code.
3. Check `config.php`: XAMPP's defaults are `DB_USER = 'root'`,
   `DB_PASS = ''` (empty) - already set correctly for a fresh XAMPP
   install. Change these only if your MySQL root password differs.

## Step 5 - Run it

1. In a browser, visit:
   `http://localhost/secure_portal_demo/seed_admin.php`
2. Create your first admin account (this is the **only** time an admin
   account is created this way - the form runs through the exact same
   `password_hash()` path as every other account, so there's no
   special-cased "backdoor" account).
3. **Delete `seed_admin.php`** (or move it out of `htdocs`) once you've
   created the admin account - leaving a public "make yourself an admin"
   page live is itself a security risk, which is worth saying out loud to
   the class.
4. Visit `http://localhost/secure_portal_demo/register.php` and create
   one or two **customer** accounts, giving each a contact number.

