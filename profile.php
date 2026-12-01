<?php
/**
 * profile.php
 * ============================================================
 * [SECURITY CONTROLS - encryption AND decryption in the UI]
 * Shows this account's contact number, DECRYPTED for display, and
 * lets the user update it, ENCRYPTING it again before it's saved.
 * This is the reversible counterpart to login.php's one-way
 * password hashing - contrast the two directly with students.
 *
 * [SECURITY PLANNING - ownership, not just role]
 * Every role can reach this page, but the query is always scoped
 * to $_SESSION['user_id'] - a Customer can only ever see or change
 * their OWN contact number, never anyone else's.
 * ============================================================
 */
require_once __DIR__ . '/includes/db.php';
require_once __DIR__ . '/includes/auth.php';
require_once __DIR__ . '/includes/crypto.php';

require_login();

$message = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $newContact = trim($_POST['contact'] ?? '');

    // Encrypt the NEW value before it ever reaches the database.
    $contactEncrypted = $newContact !== '' ? encrypt_data($newContact) : null;

    $stmt = $conn->prepare(
        "UPDATE users SET contact_encrypted = ? WHERE id = ?"
    );
    $stmt->bind_param("si", $contactEncrypted, $_SESSION['user_id']);
    $stmt->execute();
    $stmt->close();

    log_event($_SESSION['username'], 'UPDATE_PROFILE', 'SUCCESS', 'Contact number updated');
    $message = 'Contact number updated.';
}

// Fetch the (still-encrypted) current value, scoped to THIS user only.
$stmt = $conn->prepare("SELECT contact_encrypted FROM users WHERE id = ?");
$stmt->bind_param("i", $_SESSION['user_id']);
$stmt->execute();
$row = $stmt->get_result()->fetch_assoc();
$stmt->close();

// Decrypt ONLY at the moment of display, it is never stored in
// plain text anywhere, including here in PHP memory longer than needed.
$contactPlain = decrypt_data($row['contact_encrypted'] ?? null);
?>
<!DOCTYPE html>
<html>
<head><title>My Profile Secure Portal</title>
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <link rel="stylesheet" href="style.css">
</head>
<body class="app">
    <h1>My profile</h1>
    <?php if ($message): ?>
        <p class="alert success"><?= htmlspecialchars($message) ?></p>
    <?php endif; ?>
    <p>Username: <strong><?= htmlspecialchars($_SESSION['username']) ?></strong></p>
    <form method="post">
        <label>Contact number:
            <input type="text" name="contact" value="<?= htmlspecialchars($contactPlain) ?>">
        </label>
        <button type="submit">Save</button>
    </form>
    <p><a href="dashboard.php">Back to dashboard</a></p>
</body>
</html>
