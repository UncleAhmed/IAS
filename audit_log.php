<?php
/**
 * audit_log.php
 * ============================================================
 * [AUDIT TRAIL & LOG ANALYSIS - "analyze... logged user activities"]
 * ============================================================
 */
require_once __DIR__ . '/includes/db.php';
require_once __DIR__ . '/includes/auth.php';

require_login();
require_role(['admin']); // Staff/Customer get a 403 here automatically

log_event($_SESSION['username'], 'VIEW_AUDIT_LOG', 'SUCCESS');

$result = $conn->query(
    "SELECT username, action, result, details, ip_address, created_at
     FROM audit_log ORDER BY created_at DESC LIMIT 200"
);
?>
<!DOCTYPE html>
<html>
<head><title>Audit Trail - Secure Portal Demo</title>
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <link rel="stylesheet" href="style.css">
</head>
<body class="app">
    <h1>Audit trail (most recent 200 events)</h1>
    <table border="1" cellpadding="6">
        <tr>
            <th>When</th><th>Username</th><th>Action</th><th>Result</th><th>Details</th><th>IP</th>
        </tr>
        <?php while ($row = $result->fetch_assoc()): ?>
        <tr>
            <td><?= htmlspecialchars($row['created_at']) ?></td>
            <td><?= htmlspecialchars($row['username']) ?></td>
            <td><?= htmlspecialchars($row['action']) ?></td>
            <td>
                <span class="badge <?= $row['result'] === 'SUCCESS' ? 'ok' : ($row['result'] === 'DENIED' ? 'warn' : 'bad') ?>">
                    <?= htmlspecialchars($row['result']) ?>
                </span>
            </td>
            <td><?= htmlspecialchars($row['details']) ?></td>
            <td><?= htmlspecialchars($row['ip_address']) ?></td>
        </tr>
        <?php endwhile; ?>
    </table>
    <p><a href="risk_report.php">View the evaluated security report &rarr;</a></p>
    <p><a href="dashboard.php">Back to dashboard</a></p>
</body>
</html>
