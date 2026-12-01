<?php
/**
 * login.php
 * ============================================================
 * This single file is the best one to put on screen when
 * discussing all FOUR topics together:
 *
 *   [RISK ASSESSMENT]  a weak-password / brute-force THREAT exists
 *                       here - this is the highest-traffic, most
 *                       attacked page in almost any real system.
 *   [SECURITY CONTROLS] prepared statements (stop SQL injection),
 *                       password_verify() (stop plain-text risk),
 *                       and account lockout (stop brute force).
 *   [AUDIT TRAIL]       every single attempt - success, failure,
 *                       or lockout - is logged via log_event().
 * ============================================================
 */
require_once __DIR__ . '/includes/db.php';
require_once __DIR__ . '/includes/auth.php';

$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = trim($_POST['username'] ?? '');
    $password = $_POST['password'] ?? '';

    // ---- [RISK ASSESSMENT -> MITIGATION] Step 1: is this account
    // currently locked from too many recent failures? If so, refuse
    // immediately - don't even check the password.
    if (is_account_locked($conn, $username)) {
        log_event($username, 'LOGIN', 'DENIED', 'Account temporarily locked');
        $error = 'This account is temporarily locked due to repeated failed attempts. Try again later.';
    } else {
        // ---- [SECURITY CONTROLS] Step 2: prepared statement.
        // $username is bound as DATA here, never built into the SQL
        // string. A classic injection payload like
        //     ' OR '1'='1
        // is treated as a literal (and nonexistent) username - it
        // cannot change what this query means.
        $stmt = $conn->prepare(
            "SELECT id, password_hash, role FROM users WHERE username = ?"
        );
        $stmt->bind_param("s", $username);
        $stmt->execute();
        $user = $stmt->get_result()->fetch_assoc();
        $stmt->close();

        // ---- [SECURITY CONTROLS] Step 3: verify against the HASH.
        // We never compare $password directly to anything stored -
        // password_verify() re-hashes $password internally and
        // compares the hashes.
        if ($user && password_verify($password, $user['password_hash'])) {
            // SUCCESS path
            session_regenerate_id(true); // new session id — stops session fixation
            $_SESSION['user_id']  = $user['id'];
            $_SESSION['username'] = $username;
            $_SESSION['role']     = $user['role'];

            clear_failed_attempts($conn, $username);
            log_event($username, 'LOGIN', 'SUCCESS', 'Role: ' . $user['role']);

            header('Location: dashboard.php');
            exit;
        } else {
            // FAILURE path - deliberately the SAME message whether the
            // username didn't exist or the password was wrong. Telling
            // them apart would let an attacker discover which
            // usernames are real (information disclosure).
            if ($user) {
                // [RISK ASSESSMENT -> MITIGATION] only count real
                // accounts toward the lockout, so a flood of random
                // usernames can't lock out real customers.
                register_failed_attempt($conn, $username);
            }
            log_event($username, 'LOGIN', 'FAILED', 'Invalid username or password');
            $error = 'Invalid username or password.';
        }
    }
}
?>
<!DOCTYPE html>
<html>
<head><title>Log in Secure Portal</title>
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <link rel="stylesheet" href="style.css">
</head>
<body class="auth">
    <h1>Log in</h1>
    <?php if (isset($_GET['registered'])): ?>
        <p class="alert success">Account created you can log in now.</p>
    <?php endif; ?>
    <?php if ($error): ?>
        <p class="alert error"><?= htmlspecialchars($error) ?></p>
    <?php endif; ?>
    <form method="post">
        <label>Username: <input type="text" name="username" required></label><br>
        <label>Password: <input type="password" name="password" required></label><br>
        <button type="submit">Log in</button>
    </form>
    <p><a href="register.php">Need an account? Register</a></p>
</body>
</html>
