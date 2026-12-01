<?php
/**
 * logout.php - [AUDIT TRAIL] logs the logout, then destroys the session.
 */
require_once __DIR__ . '/includes/db.php';
require_once __DIR__ . '/includes/auth.php';

if (isset($_SESSION['username'])) {
    log_event($_SESSION['username'], 'LOGOUT', 'SUCCESS');
}

$_SESSION = [];
session_destroy();
header('Location: login.php');
exit;
