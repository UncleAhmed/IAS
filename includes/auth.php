<?php
/**
 * includes/auth.php
 * ============================================================
 * Shared helpers for:
 *   [SECURITY CONTROLS]        require_role() / require_login()
 *   [AUDIT TRAIL & LOG ANALYSIS]  log_event()
 *   [RISK ASSESSMENT mitigation]  is_account_locked() / register_failed_attempt()
 * ============================================================
 */

/**
 * [SECURITY CONTROLS — Role-Based Access Control]
 * Blocks the request with HTTP 403 unless the logged-in user's role
 * is in $allowed. This is DEFAULT DENY: if the role isn't explicitly
 * listed, access is refused — the opposite of a system that allows
 * everything unless specifically blocked.
 *
 * @param string[] $allowed e.g. ['admin'] or ['admin', 'staff']
 */
function require_role(array $allowed): void
{
    if (!isset($_SESSION['role']) || !in_array($_SESSION['role'], $allowed, true)) {
        // [AUDIT TRAIL] Log the denial itself — a denied attempt is a
        // security event worth analyzing later, just like a success.
        log_event(
            $_SESSION['username'] ?? 'unknown',
            'ACCESS_DENIED',
            'DENIED',
            'Tried to reach ' . ($_SERVER['PHP_SELF'] ?? 'a restricted page')
        );
        http_response_code(403);
        header('Content-Type: text/plain');
        exit("403 Forbidden — your role does not have permission to view this page.");
    }
}

/** Require ANY logged-in user, regardless of role. */
function require_login(): void
{
    if (!isset($_SESSION['user_id'])) {
        header('Location: login.php');
        exit;
    }
}

/**
 * [AUDIT TRAIL & LOG ANALYSIS]
 * Writes ONE row to audit_log for every security-relevant event.
 * This is the single function every other file calls — keeping
 * logging in one place means the FORMAT of every log row is
 * guaranteed consistent, which is what makes risk_report.php's
 * later analysis possible at all.
 */
function log_event(string $username, string $action, string $result, string $details = ''): void
{
    global $conn;

    $ip = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';

    $stmt = $conn->prepare(
        "INSERT INTO audit_log (username, action, result, details, ip_address)
         VALUES (?, ?, ?, ?, ?)"
    );
    $stmt->bind_param("sssss", $username, $action, $result, $details, $ip);
    $stmt->execute();
    $stmt->close();
}

/**
 * [RISK ASSESSMENT — mitigating the "weak password / brute force" threat]
 * Checks whether this username is currently locked out after too many
 * failed login attempts. Returns true if still locked.
 */
function is_account_locked(mysqli $conn, string $username): bool
{
    $stmt = $conn->prepare("SELECT locked_until FROM users WHERE username = ?");
    $stmt->bind_param("s", $username);
    $stmt->execute();
    $result = $stmt->get_result();
    $row = $result->fetch_assoc();
    $stmt->close();

    if (!$row || empty($row['locked_until'])) {
        return false;
    }

    return strtotime($row['locked_until']) > time();
}

/**
 * [RISK ASSESSMENT mitigation] Called after EVERY failed login.
 * After 5 failures, locks the account for 15 minutes. This is the
 * concrete control that turns "brute force is a risk" (a planning
 * statement) into actual, working mitigation.
 */
function register_failed_attempt(mysqli $conn, string $username): void
{
    $maxAttempts = 5;
    $lockMinutes = 15;

    $stmt = $conn->prepare(
        "UPDATE users SET failed_attempts = failed_attempts + 1 WHERE username = ?"
    );
    $stmt->bind_param("s", $username);
    $stmt->execute();
    $stmt->close();

    $stmt = $conn->prepare("SELECT failed_attempts FROM users WHERE username = ?");
    $stmt->bind_param("s", $username);
    $stmt->execute();
    $row = $stmt->get_result()->fetch_assoc();
    $stmt->close();

    if ($row && $row['failed_attempts'] >= $maxAttempts) {
        $lockUntil = date('Y-m-d H:i:s', time() + $lockMinutes * 60);
        $stmt = $conn->prepare(
            "UPDATE users SET locked_until = ?, failed_attempts = 0 WHERE username = ?"
        );
        $stmt->bind_param("ss", $lockUntil, $username);
        $stmt->execute();
        $stmt->close();

        log_event($username, 'ACCOUNT_LOCKED', 'DENIED', "Locked until $lockUntil after $row[failed_attempts] failed attempts");
    }
}

/** Reset the failed-attempt counter after a successful login. */
function clear_failed_attempts(mysqli $conn, string $username): void
{
    $stmt = $conn->prepare(
        "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE username = ?"
    );
    $stmt->bind_param("s", $username);
    $stmt->execute();
    $stmt->close();
}
