<?php
declare(strict_types=1);

require __DIR__ . '/oauth-lib.php';

// Pagina di consenso: Claude chiede di collegarsi; si conferma con la password del cockpit.

// CSP propria: niente form-action, altrimenti alcuni browser bloccano il ritorno a claude.ai dopo il consenso.
header("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'");
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header('X-Frame-Options: DENY');
header('X-Robots-Tag: noindex, nofollow');
header('Cache-Control: no-store');
header('Content-Type: text/html; charset=utf-8');

function page(string $title, string $inner, int $code = 200): never
{
    http_response_code($code);
    echo '<!doctype html><html lang="it"><head><meta charset="utf-8">'
        . '<meta name="viewport" content="width=device-width, initial-scale=1">'
        . '<meta name="robots" content="noindex, nofollow"><meta name="color-scheme" content="light dark">'
        . '<title>' . htmlspecialchars($title, ENT_QUOTES) . '</title><style>'
        . 'body{font:16px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;margin:0;padding:24px 16px;background:Canvas;color:CanvasText}'
        . 'main{max-width:420px;margin:8vh auto 0}h1{font-size:1.3rem;margin:0 0 12px}p{margin:0 0 14px}'
        . 'input,button{font:inherit;padding:12px;border-radius:8px;border:1px solid #8886;width:100%;box-sizing:border-box}'
        . 'button{background:#2b6cd4;color:#fff;border-color:#2b6cd4;margin-top:12px;cursor:pointer}'
        . '.err{color:#c62828}.muted{opacity:.7;font-size:.9rem}'
        . '</style></head><body><main>' . $inner . '</main></body></html>';
    exit;
}

function esc(string $v): string
{
    return htmlspecialchars($v, ENT_QUOTES);
}

$src = $_SERVER['REQUEST_METHOD'] === 'POST' ? $_POST : $_GET;
$p = [];
foreach (['response_type', 'client_id', 'redirect_uri', 'code_challenge', 'code_challenge_method', 'state', 'scope', 'resource'] as $k) {
    $p[$k] = is_string($src[$k] ?? null) ? (string)$src[$k] : '';
}

$client = oauth_client(oauth_read(), $p['client_id']);
if ($client === null || !in_array($p['redirect_uri'], $client['redirect_uris'], true)) {
    page('Richiesta non valida', '<h1>Richiesta non valida</h1><p>Client o indirizzo di ritorno non riconosciuti.</p>', 400);
}
if ($p['response_type'] !== 'code' || $p['code_challenge_method'] !== 'S256'
    || !preg_match('/^[A-Za-z0-9\-_]{43,128}$/', $p['code_challenge']) || strlen($p['state']) > 500) {
    page('Richiesta non valida', '<h1>Richiesta non valida</h1><p>Parametri OAuth mancanti o non supportati.</p>', 400);
}

$host = (string)parse_url($p['redirect_uri'], PHP_URL_HOST);
$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (login_blocked()) {
        page('Troppi tentativi', '<h1>Troppi tentativi</h1><p>Riprova tra 15 minuti.</p>', 429);
    }
    if (password_verify((string)($_POST['password'] ?? ''), (string)(cfg()['password_hash'] ?? ''))) {
        login_record(true);
        $code = oauth_random(32);
        $cid = $client['client_id'];
        oauth_mutate(function (array &$o) use ($code, $cid, $p) {
            $o['codes'][oauth_hash($code)] = [
                'client_id' => $cid, 'redirect_uri' => $p['redirect_uri'],
                'challenge' => $p['code_challenge'], 'exp' => time() + OAUTH_CODE_SEC,
            ];
        });
        $q = ['code' => $code];
        if ($p['state'] !== '') {
            $q['state'] = $p['state'];
        }
        $sep = str_contains($p['redirect_uri'], '?') ? '&' : '?';
        header('Location: ' . $p['redirect_uri'] . $sep . http_build_query($q), true, 302);
        exit;
    }
    login_record(false);
    usleep(600000);
    $error = 'Password non corretta.';
}

$hidden = '';
foreach ($p as $k => $v) {
    $hidden .= '<input type="hidden" name="' . esc($k) . '" value="' . esc($v) . '">';
}
page('Collega Claude', '<h1>Collegare Claude al cockpit?</h1>'
    . '<p>' . esc((string)$client['client_name']) . ' (' . esc($host) . ') potrà vedere progetti e sezioni e creare task. Nient\'altro.</p>'
    . ($error !== '' ? '<p class="err" role="alert">' . esc($error) . '</p>' : '')
    . '<form method="post" autocomplete="off">' . $hidden
    . '<input type="password" name="password" placeholder="Password del cockpit" autocomplete="current-password" required autofocus>'
    . '<button type="submit">Autorizza</button></form>'
    . '<p class="muted" style="margin-top:14px">Per annullare chiudi questa pagina.</p>');
