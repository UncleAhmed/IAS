<?php
/**
 * risk_report.php
 * ============================================================
 * [AUDIT TRAIL & LOG ANALYSIS "evaluate security reports from
 *  system log analysis and audit trails"]
 *
 * This is the file that turns raw rows from audit_log.php into an
 * ANALYZED, EVALUATED security report: it looks for patterns, rates
 * how serious each one is, and recommends a next step exactly the
 * CLO's "analyze and evaluate" behavior, built on the "audit trails
 * and system logs" the app itself produced.
 *
 * [RISK ASSESSMENT - the logical flow this file demonstrates]
 *
 *   THREAT (brute-force login)
 *        |
 *        v
 *   login.php lets the attacker try repeatedly -------- unmitigated risk
 *        |
 *        v
 *   [MITIGATION] register_failed_attempt() locks the account
 *   after 5 failures (includes/auth.php) --------------- control applied
 *        |
 *        v
 *   log_event() records every attempt AND the lockout ---- evidence created
 *        |
 *        v
 *   THIS FILE reads that evidence back and reports:
 *   "here is a threat, here is whether it was mitigated,
 *    here is what to do about accounts where it was not."
 * ============================================================
 */
require_once __DIR__ . '/includes/db.php';
require_once __DIR__ . '/includes/auth.php';

require_login();
require_role(['admin']);

log_event($_SESSION['username'], 'VIEW_RISK_REPORT', 'SUCCESS');

// ---- Finding 1: possible brute-force attempts -------------------------
// [RISK ASSESSMENT] A simple THRESHOLD rule: 3+ failed logins for the
// same username counts as suspicious enough to report on. (In a real
// system you would also add a time window, see the README for how
// to extend this query with a "within the last N minutes" clause.)
$bruteForceThreshold = 3;

$sql = "SELECT username, COUNT(*) AS failed_count,
               MIN(created_at) AS first_seen, MAX(created_at) AS last_seen
        FROM audit_log
        WHERE action = 'LOGIN' AND result = 'FAILED'
        GROUP BY username
        HAVING COUNT(*) >= $bruteForceThreshold
        ORDER BY failed_count DESC";
$bruteForceFindings = $conn->query($sql);

// ---- Finding 2: accounts that got locked out (mitigation fired) -------
$lockedFindings = $conn->query(
    "SELECT username, details, created_at FROM audit_log
     WHERE action = 'ACCOUNT_LOCKED' ORDER BY created_at DESC"
);

// ---- Finding 3: unauthorized access attempts (role check denials) -----
$deniedFindings = $conn->query(
    "SELECT username, details, created_at, ip_address FROM audit_log
     WHERE action = 'ACCESS_DENIED' ORDER BY created_at DESC"
);

// ---- Summary counters, for the report's header -------------------------
$totalEvents = $conn->query("SELECT COUNT(*) AS c FROM audit_log")->fetch_assoc()['c'];
$totalFailed = $conn->query("SELECT COUNT(*) AS c FROM audit_log WHERE result = 'FAILED'")->fetch_assoc()['c'];
?>
<!DOCTYPE html>
<html>
<head><title>Security Event Report Secure Portal</title>
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <link rel="stylesheet" href="style.css">
</head>
<body class="app">
    <h1>Security event &amp; risk report</h1>
    <p>Generated from <?= (int)$totalEvents ?> total audit events
       (<?= (int)$totalFailed ?> of them FAILED/DENIED).</p>

    <h2>Finding 1, Possible brute-force logins (Likelihood: High, Impact: High)</h2>
    <?php if ($bruteForceFindings->num_rows === 0): ?>
        <p>None detected (no username has <?= $bruteForceThreshold ?>+ failed logins yet).</p>
    <?php else: ?>
        <table border="1" cellpadding="6">
            <tr><th>Username</th><th>Failed attempts</th><th>First seen</th><th>Last seen</th><th>Recommendation</th></tr>
            <?php while ($row = $bruteForceFindings->fetch_assoc()): ?>
            <tr>
                <td><?= htmlspecialchars($row['username']) ?></td>
                <td class="count"><?= (int)$row['failed_count'] ?></td>
                <td><?= htmlspecialchars($row['first_seen']) ?></td>
                <td><?= htmlspecialchars($row['last_seen']) ?></td>
                <td>Force a password reset for this account; confirm the lockout control engaged (see Finding 2 below).</td>
            </tr>
            <?php endwhile; ?>
        </table>
    <?php endif; ?>

    <h2>Finding 2, Mitigation evidence: accounts auto-locked (control working as designed)</h2>
    <?php if ($lockedFindings->num_rows === 0): ?>
        <p>No lockouts have fired yet.</p>
    <?php else: ?>
        <table border="1" cellpadding="6">
            <tr><th>Username</th><th>Details</th><th>When</th></tr>
            <?php while ($row = $lockedFindings->fetch_assoc()): ?>
            <tr>
                <td><?= htmlspecialchars($row['username']) ?></td>
                <td><?= htmlspecialchars($row['details']) ?></td>
                <td><?= htmlspecialchars($row['created_at']) ?></td>
            </tr>
            <?php endwhile; ?>
        </table>
        <p><em>Evaluation: the risk-assessment mitigation in includes/auth.php
           (register_failed_attempt) is functioning, the threat did not
           succeed in exhausting login attempts indefinitely.</em></p>
    <?php endif; ?>

    <h2>Finding 3, Unauthorized access attempts (role checks denying access)</h2>
    <?php if ($deniedFindings->num_rows === 0): ?>
        <p>No unauthorized access attempts recorded.</p>
    <?php else: ?>
        <table border="1" cellpadding="6">
            <tr><th>Username</th><th>Details</th><th>When</th><th>From IP</th></tr>
            <?php while ($row = $deniedFindings->fetch_assoc()): ?>
            <tr>
                <td><?= htmlspecialchars($row['username']) ?></td>
                <td><?= htmlspecialchars($row['details']) ?></td>
                <td><?= htmlspecialchars($row['created_at']) ?></td>
                <td><?= htmlspecialchars($row['ip_address']) ?></td>
            </tr>
            <?php endwhile; ?>
        </table>
        <p><em>Evaluation: require_role() in includes/auth.php is correctly
           blocking out-of-role requests before they reach any data,
           this is the RBAC control from the Security Controls unit,
           verified here using the audit trail it produces.</em></p>
    <?php endif; ?>

    <p><a href="audit_log.php">&larr; Back to raw audit trail</a> |
       <a href="dashboard.php">Dashboard</a></p>
</body>
</html>
