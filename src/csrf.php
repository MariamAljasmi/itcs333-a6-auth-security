<?php
declare(strict_types=1);

/**
 * ITCS333 A6 starter — implement CSRF token helpers.
 * A token is stored in the session and required on state-changing POSTs.
 */

function csrf_ensure_session(): void
{
    if (session_status() !== PHP_SESSION_ACTIVE) {
        session_set_cookie_params([
            'lifetime' => 0,
            'path' => '/',
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
        session_start();
    }
}

function csrf_token(): string
{
    // TODO: return the session's CSRF token, generating one if absent
    if (session_status() !== PHP_SESSION_ACTIVE) {
        session_start();}

    if (empty($_SESSION['_csrf_token']) || !is_string($_SESSION['_csrf_token'])) {
        $_SESSION['_csrf_token'] = bin2hex(random_bytes(32));}

    return $_SESSION['_csrf_token'];
}

function csrf_validate(?string $token): bool
{
    // TODO: return true when $token matches the session's token
    if (session_status() !== PHP_SESSION_ACTIVE) {
        session_start();}

    if (empty($_SESSION['_csrf_token']) || !is_string($_SESSION['_csrf_token'])) {
        return false;}

    if (!is_string($token) || $token === '') {
        return false;}

    return hash_equals($_SESSION['_csrf_token'], $token);
}
