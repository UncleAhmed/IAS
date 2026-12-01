<?php
/**
 * seed_admin.php
 * ============================================================
 * Run this ONCE, in the browser, to create the first admin
 * account, through the exact same password_hash() code path
 * every other account uses. Delete this file (or move it out of
 * htdocs) after you've created your admin account; leaving a
 * public "create an admin" page live is itself a security risk.
 * ============================================================
 */
require_once __DIR__ . '/includes/db.php';

$message = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = trim($_POST['username'] ?? '');
    $password = $_POST['password'] ?? '';

    if (strlen($username) < 3 || strlen($password) < 8) {
        $message = 'Username must be 3+ chars and password 8+ chars.';
    } else {
        // [SECURITY CONTROLS] Hash, never store the plain password.
        $hash = password_hash($password, PASSWORD_DEFAULT);

        $stmt = $conn->prepare(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, 'admin')"
        );
        $stmt->bind_param("ss", $username, $hash);

        if ($stmt->execute()) {
            $message = "Admin account '$username' created. Go to login.php "
                . "then DELETE this file (seed_admin.php) from your project.";
        } else {
            $message = 'Could not create account (username may already exist).';
        }
        $stmt->close();
    }
}
?>
<!DOCTYPE html>
<html>
<head><title>Seed Admin Account</title>
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <link rel="stylesheet" href="style.css">
</head>
<body class="auth">
    <h1>One-time setup: create the first admin account</h1>
    <?php if ($message): ?>
        <p class="alert info"><strong><?= htmlspecialchars($message) ?></strong></p>
    <?php endif; ?>
    <form method="post">
        <label>Admin username: <input type="text" name="username" required></label><br>
        <label>Admin password: <input type="password" name="password" required minlength="8"></label><br>
        <button type="submit">Create admin account</button>
    </form>
</body>
</html>
