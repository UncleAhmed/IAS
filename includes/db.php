<?php
/**
 * includes/db.php
 * ============================================================
 * Opens ONE shared, secure database connection ($conn) using
 * mysqli. Every page that touches the database includes this
 * file (which includes config.php for the credentials).
 * ============================================================
 */
require_once __DIR__ . '/../config.php';

$conn = new mysqli(DB_HOST, DB_USER, DB_PASS, DB_NAME);

if ($conn->connect_error) {
    // [SECURITY CONTROLS] Never echo $conn->connect_error straight to the
    // browser — it can reveal server paths, DB names, or versions to an
    // attacker. Log it server-side and show the user something generic.
    error_log('DB connection failed: ' . $conn->connect_error);
    die('Service temporarily unavailable. Please try again later.');
}
