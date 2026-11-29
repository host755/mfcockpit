<?php
declare(strict_types=1);

// Cockpit: funzioni comuni (configurazione, archivio su file, sessione, sicurezza).

const STORE_HEAD = "<?php http_response_code(404); exit; ?>\n";
const STATI = ['brainstorming', 'in_corso', 'in_attesa', 'completate'];

function cfg(): array
{
    static $c = null;
    if ($c === null) {
        $f = __DIR__ . '/config.php';
        $c = is_file($f) ? (array)require $f : [];
    }
    return $c;
}

function is_https(): bool
{
    return (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');
}

function send_security_headers(): void
{
    header("Content-Security-Policy: default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");
    header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: same-origin');
    header('X-Frame-Options: DENY');
    header('X-Robots-Tag: noindex, nofollow');
    if (is_https()) {
        header('Strict-Transport-Security: max-age=31536000');
    }
}

// ---------- archivio ----------

function data_dir(): string
{
    $d = __DIR__ . '/data';
    if (!is_dir($d)) {
        @mkdir($d, 0750, true);
    }
    $ht = $d . '/.htaccess';
    if (!is_file($ht)) {
        @file_put_contents($ht, "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nDeny from all\n</IfModule>\n");
    }
    $ix = $d . '/index.html';
    if (!is_file($ix)) {
        @file_put_contents($ix, '');
    }
    return $d;
}

function store_default(): array
{
    $sez = static fn(int $id, string $n) => ['id' => $id, 'name' => $n];
    return [
        'seq' => 100,
        'generato' => null,
        'projects' => [
            ['id' => 1, 'name' => 'Livetraker', 'sezioni' => [$sez(11, 'Software'), $sez(12, 'Sito'), $sez(13, 'Supporto'), $sez(14, 'Social')]],
            ['id' => 2, 'name' => 'Esibirsi', 'sezioni' => []],
            ['id' => 3, 'name' => 'MSF', 'sezioni' => []],
            ['id' => 4, 'name' => 'Marco27', 'sezioni' => []],
        ],
        'tasks' => [],
        'voci' => [],
    ];
}

function store_decode(string $raw): ?array
{
    if (str_starts_with($raw, STORE_HEAD)) {
        $raw = substr($raw, strlen(STORE_HEAD));
    }
    $j = json_decode($raw, true);
    return is_array($j) ? $j : null;
}

function store_path(): string
{
    return data_dir() . '/store.php';
}

function store_backup(string $path): void
{
    if (!is_file($path) || filesize($path) < 50) {
        return;
    }
    $bak = dirname($path) . '/backup-' . date('Ymd-H') . '.php';
    if (!is_file($bak)) {
        @copy($path, $bak);
        $all = glob(dirname($path) . '/backup-*.php') ?: [];
        sort($all);
        foreach (array_slice($all, 0, max(0, count($all) - 12)) as $old) {
            @unlink($old);
        }
    }
}

function store_read(): array
{
    $path = store_path();
    if (!is_file($path)) {
        return store_default();
    }
    $fh = fopen($path, 'rb');
    flock($fh, LOCK_SH);
    $raw = (string)stream_get_contents($fh);
    flock($fh, LOCK_UN);
    fclose($fh);
    return store_decode($raw) ?? store_default();
}

/** Legge, modifica sotto blocco esclusivo e riscrive. $fn riceve l'archivio per riferimento. */
function store_mutate(callable $fn)
{
    $path = store_path();
    $fh = fopen($path, 'c+');
    if (!$fh) {
        throw new RuntimeException('archivio non scrivibile');
    }
    flock($fh, LOCK_EX);
    $raw = (string)stream_get_contents($fh);
    $s = store_decode($raw) ?? store_default();
    store_backup($path);
    $res = $fn($s);
    $json = json_encode($s, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    ftruncate($fh, 0);
    rewind($fh);
    fwrite($fh, STORE_HEAD . $json);
    fflush($fh);
    flock($fh, LOCK_UN);
    fclose($fh);
    return $res;
}

function next_id(array &$s): int
{
    return ++$s['seq'];
}

function now_iso(): string
{
    return gmdate('Y-m-d\TH:i:s\Z');
}

// ---------- sessione e accesso ----------

function start_session(): void
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }
    $path = rtrim(str_replace('\\', '/', dirname($_SERVER['SCRIPT_NAME'] ?? '/')), '/') . '/';
    $sess = data_dir() . '/sess';
    if (!is_dir($sess)) {
        @mkdir($sess, 0750, true);
    }
    if (is_dir($sess) && is_writable($sess)) {
        session_save_path($sess);
    }
    ini_set('session.gc_maxlifetime', '2592000');
    session_name('cockpit');
    session_set_cookie_params([
        'lifetime' => 2592000,
        'path' => $path,
        'secure' => is_https(),
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
    session_start();
}

function is_authed(): bool
{
    return !empty($_SESSION['auth']);
}

function csrf_token(): string
{
    if (empty($_SESSION['csrf'])) {
        $_SESSION['csrf'] = bin2hex(random_bytes(32));
    }
    return (string)$_SESSION['csrf'];
}

function csrf_ok(): bool
{
    $h = (string)($_SERVER['HTTP_X_CSRF_TOKEN'] ?? '');
    return $h !== '' && !empty($_SESSION['csrf']) && hash_equals((string)$_SESSION['csrf'], $h);
}

/** Limita i tentativi di accesso: 8 errori in 15 minuti bloccano per il resto della finestra. */
function login_blocked(): bool
{
    $f = data_dir() . '/auth.json';
    $a = is_file($f) ? json_decode((string)file_get_contents($f), true) : [];
    $limit = time() - 900;
    $a = array_values(array_filter((array)$a, static fn($t) => is_int($t) && $t > $limit));
    return count($a) >= 8;
}

function login_record(bool $ok): void
{
    $f = data_dir() . '/auth.json';
    if ($ok) {
        @unlink($f);
        return;
    }
    $a = is_file($f) ? json_decode((string)file_get_contents($f), true) : [];
    $a = array_values(array_filter((array)$a, static fn($t) => is_int($t) && $t > time() - 900));
    $a[] = time();
    @file_put_contents($f, json_encode($a), LOCK_EX);
}

// ---------- utilità ----------

function norm(string $s): string
{
    return mb_strtolower(trim(preg_replace('/\s+/u', ' ', $s) ?? $s));
}

function find_project(array &$s, string $name, bool $create): ?int
{
    $n = norm($name);
    if ($n === '') {
        return null;
    }
    foreach ($s['projects'] as $p) {
        if (norm($p['name']) === $n) {
            return (int)$p['id'];
        }
    }
    if (!$create || mb_strlen($name) > 60) {
        return null;
    }
    $id = next_id($s);
    $s['projects'][] = ['id' => $id, 'name' => trim($name), 'sezioni' => []];
    return $id;
}

function find_sezione(array &$s, int $projectId, string $name, bool $create): ?int
{
    $n = norm($name);
    if ($n === '') {
        return null;
    }
    foreach ($s['projects'] as &$p) {
        if ((int)$p['id'] !== $projectId) {
            continue;
        }
        foreach ($p['sezioni'] as $z) {
            if (norm($z['name']) === $n) {
                return (int)$z['id'];
            }
        }
        if (!$create || mb_strlen($name) > 60) {
            return null;
        }
        $id = next_id($s);
        $p['sezioni'][] = ['id' => $id, 'name' => trim($name)];
        return $id;
    }
    return null;
}

function sezione_valid(array $s, int $projectId, ?int $sezId): bool
{
    if ($sezId === null) {
        return true;
    }
    foreach ($s['projects'] as $p) {
        if ((int)$p['id'] === $projectId) {
            foreach ($p['sezioni'] as $z) {
                if ((int)$z['id'] === $sezId) {
                    return true;
                }
            }
        }
    }
    return false;
}
