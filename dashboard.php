<?php
/**
 * dashboard.php
 * ============================================================
 * [SECURITY CONTROLS - Role-Based Access Control in the UI]
 * Everyone who logs in lands here, but WHAT THEY SEE depends on
 * their role. Note this is UI-level convenience only - the real
 * enforcement is server-side in audit_log.php / risk_report.php
 * via require_role(). Hiding a link is not a security control by
 * itself; it just avoids confusing a user who couldn't use it anyway.
 * ============================================================
 */
require_once __DIR__ . '/includes/db.php';
require_once __DIR__ . '/includes/auth.php';

require_login();
log_event($_SESSION['username'], 'VIEW_DASHBOARD', 'SUCCESS');
?>
<!DOCTYPE html>
<html>
<head><title>Dashboard Secure Portal</title>
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <link rel="stylesheet" href="style.css">
</head>
<body class="app">
    <h1>Welcome, <?= htmlspecialchars($_SESSION['username']) ?></h1>
    <p>Role: <strong><?= htmlspecialchars($_SESSION['role']) ?></strong></p>

    <ul>
        <li><a href="profile.php">My profile</a></li>

        <?php if (in_array($_SESSION['role'], ['admin'], true)): ?>
            <!-- [SECURITY PLANNING, use case rule] only Admin manages
                 the audit trail and risk reports; Staff and Customer
                 do not see these links at all. -->
            <li><a href="audit_log.php">View audit trail (admin only)</a></li>
            <li><a href="risk_report.php">View security event / risk report (admin only)</a></li>
        <?php endif; ?>
    </ul>

    <p><a href="logout.php">Log out</a></p>
</body>
</html>
