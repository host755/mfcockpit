<?php
declare(strict_types=1);

// Funzioni comuni del collegamento di Claude (OAuth + MCP). Archivio: data/oauth.php (JSON, non pubblico).

require_once __DIR__ . '/lib.php';

const OAUTH_ACCESS_SEC = 3600;
const OAUTH_REFRESH_SEC = 15552000; // 180 giorni
const OAUTH_CODE_SEC = 600;

function oauth_json(array $data, int $code = 200): never
{
    http_response_code($code);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

function oauth_error(string $err, string $desc, int $code = 400): never
{
    oauth_json(['error' => $err, 'error_description' => $desc], $code);
}

function oauth_random(int $bytes): string
{
    return rtrim(strtr(base64_encode(random_bytes($bytes)), '+/', '-_'), '=');
}

function oauth_hash(string $v): string
{
    return hash('sha256', $v);
}

function base_url(): string
{
    $host = (string)($_SERVER['HTTP_HOST'] ?? 'localhost');
    $dir = rtrim(str_replace('\\', '/', dirname((string)($_SERVER['SCRIPT_NAME'] ?? '/'))), '/');
    return (is_https() ? 'https' : 'http') . '://' . $host . $dir;
}

function bearer_token(): string
{
    $h = (string)($_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '');
    return preg_match('/^Bearer\s+(\S{20,200})$/i', $h, $m) ? $m[1] : '';
}

function oauth_path(): string
{
    return data_dir() . '/oauth.php';
}

function oauth_decode(string $raw): array
{
    if (str_starts_with($raw, STORE_HEAD)) {
        $raw = substr($raw, strlen(STORE_HEAD));
    }
    $j = json_decode($raw, true);
    $j = is_array($j) ? $j : [];
    return $j + ['clients' => [], 'codes' => [], 'tokens' => []];
}

function oauth_read(): array
{
    $f = oauth_path();
    return oauth_decode(is_file($f) ? (string)file_get_contents($f) : '');
}

/** Legge, pulisce le scadenze, esegue $fn e salva (con blocco del file). */
function oauth_mutate(callable $fn)
{
    $fh = fopen(oauth_path(), 'c+');
    if (!$fh) {
        throw new RuntimeException('archivio non scrivibile');
    }
    flock($fh, LOCK_EX);
    $o = oauth_decode((string)stream_get_contents($fh));
    $now = time();
    foreach (['codes', 'tokens'] as $k) {
        foreach ($o[$k] as $h => $r) {
            if ((int)($r['exp'] ?? 0) < $now) {
                unset($o[$k][$h]);
            }
        }
    }
    $res = $fn($o);
    ftruncate($fh, 0);
    rewind($fh);
    fwrite($fh, STORE_HEAD . json_encode($o, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
    fflush($fh);
    flock($fh, LOCK_UN);
    fclose($fh);
    return $res;
}

function oauth_client(array $o, string $id): ?array
{
    $c = $o['clients'][$id] ?? null;
    return is_array($c) ? $c + ['client_id' => $id] : null;
}

function oauth_issue_tokens(array &$o, string $clientId): array
{
    $access = oauth_random(32);
    $refresh = oauth_random(32);
    $o['tokens'][oauth_hash($access)] = ['kind' => 'access', 'client_id' => $clientId, 'exp' => time() + OAUTH_ACCESS_SEC];
    $o['tokens'][oauth_hash($refresh)] = ['kind' => 'refresh', 'client_id' => $clientId, 'exp' => time() + OAUTH_REFRESH_SEC];
    return [
        'access_token' => $access,
        'token_type' => 'Bearer',
        'expires_in' => OAUTH_ACCESS_SEC,
        'refresh_token' => $refresh,
        'scope' => 'task',
    ];
}

function valid_access_token(string $t): bool
{
    if ($t === '') {
        return false;
    }
    $r = oauth_read()['tokens'][oauth_hash($t)] ?? null;
    return is_array($r) && ($r['kind'] ?? '') === 'access' && (int)$r['exp'] > time();
}
