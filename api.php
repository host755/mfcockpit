<?php
declare(strict_types=1);

require __DIR__ . '/lib.php';

send_security_headers();
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');

function out($data, int $code = 200): never
{
    http_response_code($code);
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    exit;
}

function fail(string $msg, int $code = 400): never
{
    out(['errore' => $msg], $code);
}

$action = (string)($_GET['action'] ?? '');
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';

// Lettura delle chiusure per l'aggiornamento automatico (codice segreto, sola lettura).
if ($action === 'chiusure') {
    $key = (string)(cfg()['sync_key'] ?? '');
    if ($key === '' || !hash_equals($key, (string)($_GET['key'] ?? ''))) {
        fail('non autorizzato', 403);
    }
    $s = store_read();
    $projName = static function (int $id) use ($s): string {
        foreach ($s['projects'] as $p) {
            if ((int)$p['id'] === $id) {
                return $p['name'];
            }
        }
        return '';
    };
    $sezName = static function (int $pid, ?int $zid) use ($s): string {
        foreach ($s['projects'] as $p) {
            if ((int)$p['id'] === $pid) {
                foreach ($p['sezioni'] as $z) {
                    if ((int)$z['id'] === $zid) {
                        return $z['name'];
                    }
                }
            }
        }
        return '';
    };
    $res = ['avvisi_chiusi' => [], 'resoconti_corretti' => []];
    foreach ($s['voci'] as $v) {
        $base = [
            'progetto' => $projName((int)$v['project_id']),
            'sezione' => $sezName((int)$v['project_id'], isset($v['sezione_id']) ? (int)$v['sezione_id'] : null),
        ];
        if ($v['tipo'] === 'avviso' && ($v['stato'] ?? '') === 'chiusa') {
            $res['avvisi_chiusi'][] = $base + ['testo' => $v['testo'], 'chiusa_il' => $v['chiusa_il'] ?? null];
        }
        if ($v['tipo'] === 'resoconto' && !empty($v['testo_manuale'])) {
            $res['resoconti_corretti'][] = $base + ['testo' => $v['testo_manuale'], 'corretto_il' => $v['manuale_il'] ?? null];
        }
    }
    out($res);
}

start_session();

if ($action === 'login') {
    if ($method !== 'POST') {
        fail('metodo non valido', 405);
    }
    if (login_blocked()) {
        fail('Troppi tentativi. Riprova tra qualche minuto.', 429);
    }
    $in = json_decode((string)file_get_contents('php://input', false, null, 0, 4096), true);
    $pw = is_array($in) ? (string)($in['password'] ?? '') : '';
    $hash = (string)(cfg()['password_hash'] ?? '');
    if ($hash !== '' && $pw !== '' && password_verify($pw, $hash)) {
        login_record(true);
        session_regenerate_id(true);
        $_SESSION['auth'] = true;
        csrf_token();
        out(['ok' => true]);
    }
    login_record(false);
    usleep(600000);
    fail('Password non corretta.', 401);
}

if (!is_authed()) {
    fail('sessione scaduta', 401);
}

if ($action === 'state') {
    $s = store_read();
    out([
        'csrf' => csrf_token(),
        'generato' => $s['generato'],
        'projects' => $s['projects'],
        'tasks' => $s['tasks'],
        'voci' => $s['voci'],
    ]);
}

if ($method !== 'POST') {
    fail('metodo non valido', 405);
}
if (!csrf_ok()) {
    fail('richiesta non valida, ricarica la pagina', 403);
}
$raw = (string)file_get_contents('php://input', false, null, 0, 300000);
$in = $raw === '' ? [] : json_decode($raw, true);
if (!is_array($in)) {
    fail('dati non validi');
}

function str_field(array $in, string $k, int $max): string
{
    $v = $in[$k] ?? '';
    return is_string($v) ? mb_substr(trim($v), 0, $max) : '';
}

switch ($action) {
    case 'logout':
        $_SESSION = [];
        session_destroy();
        out(['ok' => true]);

    case 'task_save':
        $res = store_mutate(function (array &$s) use ($in) {
            $title = str_field($in, 'title', 255);
            if ($title === '') {
                return ['errore' => 'Il titolo è obbligatorio.'];
            }
            $status = (string)($in['status'] ?? 'brainstorming');
            if (!in_array($status, STATI, true)) {
                return ['errore' => 'Fascia non valida.'];
            }
            $pid = (int)($in['project_id'] ?? 0);
            if (!array_filter($s['projects'], static fn($p) => (int)$p['id'] === $pid)) {
                return ['errore' => 'Progetto non valido.'];
            }
            $zid = isset($in['sezione_id']) && $in['sezione_id'] !== null && $in['sezione_id'] !== '' ? (int)$in['sezione_id'] : null;
            if (!sezione_valid($s, $pid, $zid)) {
                return ['errore' => 'Sezione non valida per il progetto.'];
            }
            $steps = [];
            foreach (array_slice((array)($in['steps'] ?? []), 0, 50) as $st) {
                if (!is_array($st)) {
                    continue;
                }
                $t = isset($st['text']) && is_string($st['text']) ? mb_substr(trim($st['text']), 0, 500) : '';
                if ($t !== '') {
                    $steps[] = ['text' => $t, 'done' => !empty($st['done'])];
                }
            }
            $body = mb_substr(is_string($in['body'] ?? null) ? $in['body'] : '', 0, 20000);
            $now = now_iso();
            $id = (int)($in['id'] ?? 0);
            $idx = null;
            foreach ($s['tasks'] as $i => $t) {
                if ((int)$t['id'] === $id) {
                    $idx = $i;
                }
            }
            if ($id && $idx === null) {
                return ['errore' => 'Task non trovato.'];
            }
            if ($idx === null) {
                $t = ['id' => next_id($s), 'created' => $now, 'started_at' => null, 'closed_at' => null];
                $s['tasks'][] = $t;
                $idx = count($s['tasks']) - 1;
            }
            $t = $s['tasks'][$idx];
            $old = $t['status'] ?? null;
            $t['title'] = $title;
            $t['body'] = $body;
            $t['project_id'] = $pid;
            $t['sezione_id'] = $zid;
            $t['steps'] = $steps;
            $t['status'] = $status;
            $t['updated'] = $now;
            if ($old !== $status) {
                if ($status === 'in_corso' && empty($t['started_at'])) {
                    $t['started_at'] = $now;
                }
                $t['closed_at'] = $status === 'completate' ? $now : null;
            }
            $s['tasks'][$idx] = $t;
            return ['ok' => true, 'id' => $t['id']];
        });
        out($res, isset($res['errore']) ? 400 : 200);

    case 'task_move':
        $res = store_mutate(function (array &$s) use ($in) {
            $id = (int)($in['id'] ?? 0);
            $status = (string)($in['status'] ?? '');
            $before = isset($in['before_id']) ? (int)$in['before_id'] : 0;
            if (!in_array($status, STATI, true)) {
                return ['errore' => 'Fascia non valida.'];
            }
            $idx = null;
            foreach ($s['tasks'] as $i => $t) {
                if ((int)$t['id'] === $id) {
                    $idx = $i;
                }
            }
            if ($idx === null) {
                return ['errore' => 'Task non trovato.'];
            }
            $t = $s['tasks'][$idx];
            array_splice($s['tasks'], $idx, 1);
            $now = now_iso();
            if (($t['status'] ?? '') !== $status) {
                if ($status === 'in_corso' && empty($t['started_at'])) {
                    $t['started_at'] = $now;
                }
                $t['closed_at'] = $status === 'completate' ? $now : null;
                $t['status'] = $status;
                $t['updated'] = $now;
            }
            $pos = null;
            if ($before) {
                foreach ($s['tasks'] as $i => $o) {
                    if ((int)$o['id'] === $before && $o['status'] === $status) {
                        $pos = $i;
                    }
                }
            }
            if ($pos === null) {
                $pos = count($s['tasks']);
            }
            array_splice($s['tasks'], $pos, 0, [$t]);
            return ['ok' => true];
        });
        out($res, isset($res['errore']) ? 400 : 200);

    case 'task_delete':
        $id = (int)($in['id'] ?? 0);
        store_mutate(function (array &$s) use ($id) {
            $s['tasks'] = array_values(array_filter($s['tasks'], static fn($t) => (int)$t['id'] !== $id));
        });
        out(['ok' => true]);

    case 'voce_close':
    case 'voce_reopen':
        $id = (string)($in['id'] ?? '');
        $res = store_mutate(function (array &$s) use ($id, $action) {
            foreach ($s['voci'] as &$v) {
                if ($v['id'] === $id && $v['tipo'] === 'avviso') {
                    if ($action === 'voce_close') {
                        $v['stato'] = 'chiusa';
                        $v['chiusa_il'] = now_iso();
                    } else {
                        $v['stato'] = 'aperta';
                        $v['chiusa_il'] = null;
                    }
                    return ['ok' => true];
                }
            }
            return ['errore' => 'Voce non trovata.'];
        });
        out($res, isset($res['errore']) ? 404 : 200);

    case 'voce_edit':
        $id = (string)($in['id'] ?? '');
        $txt = str_field($in, 'testo', 2000);
        $res = store_mutate(function (array &$s) use ($id, $txt) {
            foreach ($s['voci'] as &$v) {
                if ($v['id'] === $id && $v['tipo'] === 'resoconto') {
                    if ($txt === '') {
                        $v['testo_manuale'] = null;
                        $v['manuale_il'] = null;
                    } else {
                        $v['testo_manuale'] = $txt;
                        $v['manuale_il'] = gmdate('Y-m-d');
                    }
                    return ['ok' => true];
                }
            }
            return ['errore' => 'Voce non trovata.'];
        });
        out($res, isset($res['errore']) ? 404 : 200);

    case 'project_add':
        $name = str_field($in, 'name', 60);
        if ($name === '') {
            fail('Nome mancante.');
        }
        $res = store_mutate(function (array &$s) use ($name) {
            if (find_project($s, $name, false) !== null) {
                return ['errore' => 'Esiste già un progetto con questo nome.'];
            }
            $id = find_project($s, $name, true);
            return ['ok' => true, 'id' => $id];
        });
        out($res, isset($res['errore']) ? 400 : 200);

    case 'sezione_add':
        $pid = (int)($in['project_id'] ?? 0);
        $name = str_field($in, 'name', 60);
        if ($name === '') {
            fail('Nome mancante.');
        }
        $res = store_mutate(function (array &$s) use ($pid, $name) {
            if (!array_filter($s['projects'], static fn($p) => (int)$p['id'] === $pid)) {
                return ['errore' => 'Progetto non trovato.'];
            }
            if (find_sezione($s, $pid, $name, false) !== null) {
                return ['errore' => 'Esiste già una sezione con questo nome.'];
            }
            return ['ok' => true, 'id' => find_sezione($s, $pid, $name, true)];
        });
        out($res, isset($res['errore']) ? 400 : 200);

    case 'rename':
        $kind = (string)($in['kind'] ?? '');
        $id = (int)($in['id'] ?? 0);
        $name = str_field($in, 'name', 60);
        if ($name === '' || !in_array($kind, ['project', 'sezione'], true)) {
            fail('Dati non validi.');
        }
        $res = store_mutate(function (array &$s) use ($kind, $id, $name) {
            foreach ($s['projects'] as &$p) {
                if ($kind === 'project' && (int)$p['id'] === $id) {
                    $p['name'] = $name;
                    return ['ok' => true];
                }
                if ($kind === 'sezione') {
                    foreach ($p['sezioni'] as &$z) {
                        if ((int)$z['id'] === $id) {
                            $z['name'] = $name;
                            return ['ok' => true];
                        }
                    }
                }
            }
            return ['errore' => 'Non trovato.'];
        });
        out($res, isset($res['errore']) ? 404 : 200);

    default:
        fail('azione sconosciuta', 404);
}
