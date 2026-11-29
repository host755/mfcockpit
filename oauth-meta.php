<?php
declare(strict_types=1);

require __DIR__ . '/oauth-lib.php';

// Metadati OAuth: server di autorizzazione (predefinito) e risorsa protetta (?r=resource).
// Raggiungibili anche come /.well-known/openid-configuration, /.well-known/oauth-authorization-server
// e /.well-known/oauth-protected-resource dentro questa cartella (vedi .htaccess): sono i percorsi
// che i client cercano partendo da un indirizzo con sottocartella.

send_security_headers();
$base = base_url();
$path = (string)parse_url((string)($_SERVER['REQUEST_URI'] ?? ''), PHP_URL_PATH);

if (($_GET['r'] ?? '') === 'resource' || str_contains($path, '/.well-known/oauth-protected-resource')) {
    oauth_json([
        'resource' => $base . '/mcp.php',
        'authorization_servers' => [$base],
        'bearer_methods_supported' => ['header'],
        'scopes_supported' => ['task'],
    ]);
}

oauth_json([
    'issuer' => $base,
    'authorization_endpoint' => $base . '/oauth-authorize.php',
    'token_endpoint' => $base . '/oauth-token.php',
    'registration_endpoint' => $base . '/oauth-register.php',
    'response_types_supported' => ['code'],
    'grant_types_supported' => ['authorization_code', 'refresh_token'],
    'code_challenge_methods_supported' => ['S256'],
    'token_endpoint_auth_methods_supported' => ['none'],
    'scopes_supported' => ['task'],
]);
