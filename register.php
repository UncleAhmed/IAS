<?php
/**
 * register.php
 * ============================================================
 * Public self-registration - ALWAYS creates a 'customer' account.
 *
 * [SECURITY PLANNING - core user roles & use cases]
 * Only 'customer' is self-service. 'staff' and 'admin' are
 * provisioned separately (seed_admin.php, or an admin-only screen
 * you could add) - this is the "use case rule" from the lecture:
 * every action needs an authorized role AND a defined purpose, and
 * "anyone can make themselves an admin" has neither.
 * ============================================================
 */
require_once __DIR__ . '/includes/db.php';
require_once __DIR__ . '/includes/auth.php';
require_once __DIR__ . '/includes/crypto.php';

$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = trim($_POST['username'] ?? '');
    $password = $_POST['password'] ?? '';
    $contact  = trim($_POST['contact'] ?? '');

    // [SECURITY PLANNING - testable security requirement]
    // "A username must be unique and at least 3 characters; a
    // password must be at least 8 characters." Written so it can
    // be checked, not just hoped for.
    if (strlen($username) < 3) {
        $error = 'Username must be at least 3 characters.';
    } elseif (strlen($password) < 8) {
        $error = 'Password must be at least 8 characters.';
    } else {
        // [SECURITY CONTROLS - password hashing]
        // password_hash() is ONE-WAY: there is no function that
        // turns $hash back into $password. That's the point - even
        // if this table is stolen, the real passwords are not in it.
        $hash = password_hash($password, PASSWORD_DEFAULT);

        // [SECURITY CONTROLS- encryption, not hashing]
        // The contact number IS reversible by design (we need to show
        // it back to the user on their profile), so it is ENCRYPTED,
        // not hashed. See includes/crypto.php.
        $contactEncrypted = $contact !== '' ? encrypt_data($contact) : null;

        // [SECURITY CONTROLS- SQL injection prevention]
        // Prepared statement: $username/$hash/$contactEncrypted are
        // bound as DATA, never concatenated into the SQL string.
        $stmt = $conn->prepare(
            "INSERT INTO users (username, password_hash, role, contact_encrypted)
             VALUES (?, ?, 'customer', ?)"
        );
        $stmt->bind_param("sss", $username, $hash, $contactEncrypted);

        if ($stmt->execute()) {
            log_event($username, 'REGISTER', 'SUCCESS', 'New customer account created');
            header('Location: login.php?registered=1');
            exit;
        } else {
            $error = 'Could not create account — username may already be taken.';
        }
        $stmt->close();
    }
}
?>
<!DOCTYPE html>
<html>
<head><title>Register Secure Portal</title>
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <link rel="stylesheet" href="style.css">
</head>
<body class="auth">
    <h1>Create a customer account</h1>
    <?php if ($error): ?>
        <p class="alert error"><?= htmlspecialchars($error) ?></p>
    <?php endif; ?>
    <form method="post">
        <label>Username: <input type="text" name="username" required></label><br>
        <label>Password: <input type="password" name="password" required minlength="8"></label><br>
        <label>Contact number (will be encrypted): <input type="text" name="contact"></label><br>
        <button type="submit">Register</button>
    </form>
    <p><a href="login.php">Already have an account? Log in</a></p>
</body>
</html>
