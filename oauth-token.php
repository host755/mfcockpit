<?php
declare(strict_types=1);

require __DIR__ . '/oauth-lib.php';

// Scambio codice/refresh token con token di accesso (PKCE S256, client pubblico).

send_security_headers();
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    oauth_error('invalid_request', 'Metodo non consentito', 405);
}
$in = $_POST;
if (!$in) {
    $raw = file_get_contents('php://input');
    $j = json_decode($raw === false ? '' : substr($raw, 0, 20000), true);
    $in = is_array($j) ? $j : [];
}
$grant = (string)($in['grant_type'] ?? '');
$clientId = (string)($in['client_id'] ?? '');

if (oauth_client(oauth_read(), $clientId) === null) {
    oauth_error('invalid_client', 'Client sconosciuto', 401);
}

if ($grant === 'authorization_code') {
    $code = (string)($in['code'] ?? '');
    $redirect = (string)($in['redirect_uri'] ?? '');
    $verifier = (string)($in['code_verifier'] ?? '');
    if ($code === '' || strlen($code) > 200 || !preg_match('/^[A-Za-z0-9\-._~]{43,128}$/', $verifier)) {
        oauth_error('invalid_request', 'Parametri mancanti o non validi');
    }
    $hash = oauth_hash($code);
    $calc = rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');
    $res = oauth_mutate(function (array &$o) use ($hash, $clientId, $redirect, $calc) {
        $row = $o['codes'][$hash] ?? null;
        unset($o['codes'][$hash]); // monouso: consumato anche se la verifica fallisce
        if (!is_array($row)) {
            return null;
        }
        if (!hash_equals((string)$row['client_id'], $clientId) || !hash_equals((string)$row['redirect_uri'], $redirect)
            || !hash_equals((string)$row['challenge'], $calc)) {
            return false;
        }
        return oauth_issue_tokens($o, $clientId);
    });
    if ($res === null) {
        oauth_error('invalid_grant', 'Codice non valido o scaduto');
    }
    if ($res === false) {
        oauth_error('invalid_grant', 'Verifica PKCE o redirect non valida');
    }
    oauth_json($res);
}

if ($grant === 'refresh_token') {
    $refresh = (string)($in['refresh_token'] ?? '');
    if ($refresh === '' || strlen($refresh) > 200) {
        oauth_error('invalid_request', 'refresh_token mancante');
    }
    $hash = oauth_hash($refresh);
    $res = oauth_mutate(function (array &$o) use ($hash, $clientId) {
        $r = $o['tokens'][$hash] ?? null;
        if (!is_array($r) || ($r['kind'] ?? '') !== 'refresh' || !hash_equals((string)$r['client_id'], $clientId)) {
            return null;
        }
        // rotazione: il vecchio refresh token resta valido ancora 24 ore (risposta persa, nuovi tentativi)
        $o['tokens'][$hash]['exp'] = min((int)$r['exp'], time() + 86400);
        return oauth_issue_tokens($o, $clientId);
    });
    if ($res === null) {
        oauth_error('invalid_grant', 'Refresh token non valido o scaduto');
    }
    oauth_json($res);
}

oauth_error('unsupported_grant_type', 'Tipo di grant non supportato');
