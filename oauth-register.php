<?php
declare(strict_types=1);

require __DIR__ . '/oauth-lib.php';

// Registrazione dinamica del client (RFC 7591): Claude si registra da solo al primo collegamento.

send_security_headers();
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    oauth_error('invalid_request', 'Metodo non consentito', 405);
}
$raw = file_get_contents('php://input');
$in = json_decode($raw === false ? '' : substr($raw, 0, 20000), true);
if (!is_array($in)) {
    oauth_error('invalid_client_metadata', 'JSON non valido');
}

$uris = $in['redirect_uris'] ?? null;
if (!is_array($uris) || count($uris) < 1 || count($uris) > 5) {
    oauth_error('invalid_redirect_uri', 'redirect_uris mancante o non valido');
}
$clean = [];
foreach ($uris as $u) {
    $u = (string)$u;
    $p = parse_url($u);
    $ok = $p !== false && isset($p['scheme'], $p['host']) && strlen($u) <= 500 && !isset($p['fragment'])
        && ($p['scheme'] === 'https' || ($p['scheme'] === 'http' && in_array($p['host'], ['localhost', '127.0.0.1', '[::1]'], true)));
    if (!$ok) {
        oauth_error('invalid_redirect_uri', 'redirect_uri non ammesso: ' . substr($u, 0, 100));
    }
    $clean[] = $u;
}
$name = trim((string)preg_replace('/[\x00-\x1f]+/u', ' ', (string)($in['client_name'] ?? '')));
$name = mb_substr($name === '' ? 'Client' : $name, 0, 100);

$clientId = 'cl_' . oauth_random(16);
$full = oauth_mutate(function (array &$o) use ($clientId, $name, $clean) {
    if (count($o['clients']) >= 300) {
        return true;
    }
    $o['clients'][$clientId] = ['client_name' => $name, 'redirect_uris' => $clean, 'created' => time()];
    return false;
});
if ($full) {
    oauth_error('server_error', 'Troppe registrazioni', 503);
}

oauth_json([
    'client_id' => $clientId,
    'client_name' => $name,
    'redirect_uris' => $clean,
    'grant_types' => ['authorization_code', 'refresh_token'],
    'response_types' => ['code'],
    'token_endpoint_auth_method' => 'none',
    'client_id_issued_at' => time(),
], 201);
