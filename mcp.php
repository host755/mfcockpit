<?php
declare(strict_types=1);

require __DIR__ . '/oauth-lib.php';

// Endpoint MCP (Streamable HTTP, solo risposte JSON): strumenti per elencare progetti/sezioni e creare task nel cockpit.

send_security_headers();
header('Content-Type: application/json; charset=utf-8');

function rpc_out(mixed $id, array $payload, int $code = 200): never
{
    http_response_code($code);
    echo json_encode(['jsonrpc' => '2.0', 'id' => $id] + $payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    exit;
}

function rpc_err(mixed $id, int $code, string $msg, int $http = 200): never
{
    rpc_out($id, ['error' => ['code' => $code, 'message' => $msg]], $http);
}

function tool_text(mixed $id, string $text, bool $isError = false): never
{
    $r = ['content' => [['type' => 'text', 'text' => $text]]];
    if ($isError) {
        $r['isError'] = true;
    }
    rpc_out($id, ['result' => $r]);
}

if (!valid_access_token(bearer_token())) {
    header('WWW-Authenticate: Bearer resource_metadata="' . base_url() . '/oauth-meta.php?r=resource"');
    http_response_code(401);
    echo json_encode(['error' => 'unauthorized']);
    exit;
}

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Allow: POST');
    http_response_code(405);
    echo json_encode(['error' => 'Metodo non consentito']);
    exit;
}

$raw = file_get_contents('php://input');
if ($raw === false || strlen($raw) > 200000) {
    rpc_err(null, -32600, 'Richiesta troppo grande', 413);
}
$msg = json_decode($raw, true);
if (!is_array($msg) || array_is_list($msg) || ($msg['jsonrpc'] ?? '') !== '2.0' || !is_string($msg['method'] ?? null)) {
    rpc_err(null, -32700, 'JSON-RPC non valido', 400);
}

$id = $msg['id'] ?? null;
$method = $msg['method'];
$params = is_array($msg['params'] ?? null) ? $msg['params'] : [];

// notifiche e risposte (senza id): si accettano senza corpo
if (!array_key_exists('id', $msg)) {
    http_response_code(202);
    exit;
}

$tools = [
    [
        'name' => 'list_projects',
        'description' => 'Elenca i progetti del cockpit di Marco con le rispettive sezioni. Usalo se non sei sicuro del nome esatto di progetto o sezione.',
        'inputSchema' => ['type' => 'object', 'properties' => new stdClass()],
        'annotations' => ['title' => 'Elenca progetti', 'readOnlyHint' => true],
    ],
    [
        'name' => 'create_task',
        'description' => 'Crea un task nel cockpit di Marco, dentro un progetto esistente (e, se serve, una sua sezione). Per creare progetti o sezioni usa create_project e create_section. Il titolo deve riprendere le parole di Marco. Se non indicato, il task va in "brainstorming".',
        'inputSchema' => [
            'type' => 'object',
            'properties' => [
                'project' => ['type' => 'string', 'description' => 'Nome esatto del progetto (vedi list_projects)'],
                'section' => ['type' => 'string', 'description' => 'Nome della sezione del progetto (facoltativa)'],
                'title' => ['type' => 'string', 'description' => 'Titolo del task, massimo 255 caratteri'],
                'status' => ['type' => 'string', 'enum' => STATI, 'description' => 'Corsia; predefinita brainstorming. in_attesa = colonna "Da fare" (prima di in_corso)'],
                'body' => ['type' => 'string', 'description' => 'Note in testo semplice (facoltative)'],
                'steps' => ['type' => 'array', 'items' => ['type' => 'string'], 'description' => 'Step da seguire (facoltativi)'],
            ],
            'required' => ['project', 'title'],
        ],
        'annotations' => ['title' => 'Crea task', 'readOnlyHint' => false, 'destructiveHint' => false],
    ],
    [
        'name' => 'list_tasks',
        'description' => 'Elenca i task di un progetto (e, se serve, di una sezione) con id, corsia e numero di step. Serve per trovare l\'id esatto prima di update_task o per controllare doppioni.',
        'inputSchema' => [
            'type' => 'object',
            'properties' => [
                'project' => ['type' => 'string', 'description' => 'Nome esatto del progetto'],
                'section' => ['type' => 'string', 'description' => 'Nome della sezione (facoltativa)'],
                'show_steps' => ['type' => 'boolean', 'description' => 'Se true mostra anche il testo degli step (predefinito false)'],
            ],
            'required' => ['project'],
        ],
        'annotations' => ['title' => 'Elenca task', 'readOnlyHint' => true],
    ],
    [
        'name' => 'update_task',
        'description' => 'Modifica un task esistente del cockpit: titolo, corsia, note, aggiunta o rimozione di step. Il task si indica con l\'id (da list_tasks). Per spostare step da un task a un altro: remove_steps sul primo e add_steps sul secondo. Con section sposta il task in un\'altra sezione dello stesso progetto (stringa vuota = nessuna sezione). Non crea e non cancella task.',
        'inputSchema' => [
            'type' => 'object',
            'properties' => [
                'id' => ['type' => 'integer', 'description' => 'Id del task (vedi list_tasks)'],
                'new_title' => ['type' => 'string', 'description' => 'Nuovo titolo, massimo 255 caratteri (facoltativo)'],
                'status' => ['type' => 'string', 'enum' => STATI, 'description' => 'Nuova corsia (facoltativa)'],
                'body' => ['type' => 'string', 'description' => 'Nuove note, sostituiscono le precedenti (facoltativo)'],
                'remove_steps' => ['type' => 'array', 'items' => ['type' => 'string'], 'description' => 'Testo esatto degli step da togliere (facoltativo)'],
                'add_steps' => ['type' => 'array', 'items' => ['type' => 'string'], 'description' => 'Step da aggiungere (facoltativo)'],
                'add_at' => ['type' => 'string', 'enum' => ['start', 'end'], 'description' => 'Dove aggiungere gli step; predefinito end'],
                'section' => ['type' => 'string', 'description' => 'Sposta il task in questa sezione del suo progetto; stringa vuota = nessuna sezione (facoltativo)'],
            ],
            'required' => ['id'],
        ],
        'annotations' => ['title' => 'Modifica task', 'readOnlyHint' => false, 'destructiveHint' => false],
    ],
    [
        'name' => 'create_project',
        'description' => 'Crea un nuovo progetto (cliente) nel cockpit. Se esiste già con lo stesso nome non fa nulla.',
        'inputSchema' => [
            'type' => 'object',
            'properties' => [
                'name' => ['type' => 'string', 'description' => 'Nome del progetto, massimo 60 caratteri'],
            ],
            'required' => ['name'],
        ],
        'annotations' => ['title' => 'Crea progetto', 'readOnlyHint' => false, 'destructiveHint' => false],
    ],
    [
        'name' => 'create_section',
        'description' => 'Crea una o più sezioni dentro un progetto esistente del cockpit. Le sezioni già presenti vengono saltate.',
        'inputSchema' => [
            'type' => 'object',
            'properties' => [
                'project' => ['type' => 'string', 'description' => 'Nome esatto del progetto (vedi list_projects)'],
                'names' => ['type' => 'array', 'items' => ['type' => 'string'], 'description' => 'Nomi delle sezioni da creare, massimo 60 caratteri ciascuno'],
            ],
            'required' => ['project', 'names'],
        ],
        'annotations' => ['title' => 'Crea sezioni', 'readOnlyHint' => false, 'destructiveHint' => false],
    ],
    [
        'name' => 'delete_task',
        'description' => 'Elimina definitivamente uno o più task del cockpit, indicati per id (vedi list_tasks).',
        'inputSchema' => [
            'type' => 'object',
            'properties' => [
                'ids' => ['type' => 'array', 'items' => ['type' => 'integer'], 'description' => 'Id dei task da eliminare'],
            ],
            'required' => ['ids'],
        ],
        'annotations' => ['title' => 'Elimina task', 'readOnlyHint' => false, 'destructiveHint' => true],
    ],
    [
        'name' => 'delete_project',
        'description' => 'Elimina definitivamente un progetto del cockpit con tutte le sue sezioni, i suoi task e i suoi avvisi.',
        'inputSchema' => [
            'type' => 'object',
            'properties' => [
                'name' => ['type' => 'string', 'description' => 'Nome esatto del progetto (vedi list_projects)'],
            ],
            'required' => ['name'],
        ],
        'annotations' => ['title' => 'Elimina progetto', 'readOnlyHint' => false, 'destructiveHint' => true],
    ],
];

switch ($method) {
    case 'initialize':
        $supported = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
        $want = (string)($params['protocolVersion'] ?? '');
        rpc_out($id, ['result' => [
            'protocolVersion' => in_array($want, $supported, true) ? $want : '2025-06-18',
            'capabilities' => ['tools' => ['listChanged' => false]],
            'serverInfo' => ['name' => 'cockpit', 'version' => '1.1'],
        ]]);

    case 'ping':
        rpc_out($id, ['result' => new stdClass()]);

    case 'tools/list':
        rpc_out($id, ['result' => ['tools' => $tools]]);

    case 'tools/call':
        $name = (string)($params['name'] ?? '');
        $args = is_array($params['arguments'] ?? null) ? $params['arguments'] : [];

        if ($name === 'list_projects') {
            $s = store_read();
            $righe = [];
            foreach ($s['projects'] as $p) {
                $sez = array_column($p['sezioni'] ?? [], 'name');
                $righe[] = '- ' . $p['name'] . ($sez ? ' (sezioni: ' . implode(', ', $sez) . ')' : '');
            }
            tool_text($id, $righe ? "Progetti:\n" . implode("\n", $righe) : 'Nessun progetto.');
        }

        if ($name === 'create_task') {
            $arg = static fn(string $k, int $max): string => isset($args[$k]) && is_string($args[$k]) ? mb_substr(trim($args[$k]), 0, $max) : '';
            $title = $arg('title', 255);
            $status = $arg('status', 20) ?: 'brainstorming';
            if ($title === '') {
                tool_text($id, 'Il titolo è obbligatorio.', true);
            }
            if (!in_array($status, STATI, true)) {
                tool_text($id, 'Corsia non valida. Valori ammessi: ' . implode(', ', STATI) . '.', true);
            }
            $steps = [];
            foreach (array_slice(is_array($args['steps'] ?? null) ? $args['steps'] : [], 0, 50) as $t) {
                $t = is_string($t) ? mb_substr(trim($t), 0, 500) : '';
                if ($t !== '') {
                    $steps[] = ['text' => $t, 'done' => false];
                }
            }
            $body = $arg('body', 20000);
            $proj = $arg('project', 80);
            $sez = $arg('section', 80);

            $esito = store_mutate(function (array &$s) use ($title, $status, $steps, $body, $proj, $sez) {
                $pid = find_project($s, $proj, false);
                if ($pid === null) {
                    return ['err' => 'Progetto non trovato: "' . $proj . '". Usa list_projects per vedere i nomi esatti.'];
                }
                $zid = null;
                if ($sez !== '') {
                    $zid = find_sezione($s, $pid, $sez, false);
                    if ($zid === null) {
                        return ['err' => 'Sezione non trovata nel progetto: "' . $sez . '". Usa list_projects per vedere i nomi esatti.'];
                    }
                }
                $now = now_iso();
                $s['tasks'][] = [
                    'id' => next_id($s), 'title' => $title, 'body' => $body,
                    'project_id' => $pid, 'sezione_id' => $zid, 'steps' => $steps, 'status' => $status,
                    'created' => $now, 'updated' => $now,
                    'started_at' => $status === 'in_corso' ? $now : null,
                    'closed_at' => $status === 'completate' ? $now : null,
                ];
                return ['ok' => true];
            });
            if (isset($esito['err'])) {
                tool_text($id, $esito['err'], true);
            }
            tool_text($id, 'Creato in ' . $proj . ($sez !== '' ? ' / ' . $sez : '') . ' (' . $status . '): ' . $title);
        }

        if ($name === 'list_tasks') {
            $proj = isset($args['project']) && is_string($args['project']) ? mb_substr(trim($args['project']), 0, 80) : '';
            $sez = isset($args['section']) && is_string($args['section']) ? mb_substr(trim($args['section']), 0, 80) : '';
            $showSteps = ($args['show_steps'] ?? false) === true;
            $s = store_read();
            $pid = find_project($s, $proj, false);
            if ($pid === null) {
                tool_text($id, 'Progetto non trovato: "' . $proj . '". Usa list_projects.', true);
            }
            $zid = null;
            if ($sez !== '') {
                $zid = find_sezione($s, $pid, $sez, false);
                if ($zid === null) {
                    tool_text($id, 'Sezione non trovata: "' . $sez . '". Usa list_projects.', true);
                }
            }
            $righe = [];
            foreach ($s['tasks'] as $t) {
                if ((int)($t['project_id'] ?? 0) !== $pid || ($zid !== null && (int)($t['sezione_id'] ?? 0) !== $zid)) {
                    continue;
                }
                $st = is_array($t['steps'] ?? null) ? $t['steps'] : [];
                $fatti = count(array_filter($st, static fn($x) => !empty($x['done'])));
                $righe[] = '#' . $t['id'] . ' [' . ($t['status'] ?? '') . '] ' . ($t['title'] ?? '') . ' (step ' . $fatti . '/' . count($st) . ')';
                if ($showSteps) {
                    foreach ($st as $i => $x) {
                        $righe[] = '    ' . ($i + 1) . '. ' . (!empty($x['done']) ? '[x] ' : '[ ] ') . ($x['text'] ?? '');
                    }
                }
            }
            tool_text($id, $righe ? implode("\n", $righe) : 'Nessun task.');
        }

        if ($name === 'update_task') {
            $tid = isset($args['id']) && is_numeric($args['id']) ? (int)$args['id'] : 0;
            $listaStr = static function ($v, int $max): array {
                $out = [];
                foreach (array_slice(is_array($v) ? $v : [], 0, 50) as $t) {
                    $t = is_string($t) ? mb_substr(trim($t), 0, $max) : '';
                    if ($t !== '') {
                        $out[] = $t;
                    }
                }
                return $out;
            };
            $newTitle = isset($args['new_title']) && is_string($args['new_title']) ? mb_substr(trim($args['new_title']), 0, 255) : null;
            $newStatus = isset($args['status']) && is_string($args['status']) ? trim($args['status']) : null;
            $newBody = isset($args['body']) && is_string($args['body']) ? mb_substr(trim($args['body']), 0, 20000) : null;
            $remove = $listaStr($args['remove_steps'] ?? [], 500);
            $add = $listaStr($args['add_steps'] ?? [], 500);
            $addAt = ($args['add_at'] ?? 'end') === 'start' ? 'start' : 'end';
            $newSez = isset($args['section']) && is_string($args['section']) ? mb_substr(trim($args['section']), 0, 80) : null;
            if ($tid <= 0) {
                tool_text($id, 'Serve l\'id del task (vedi list_tasks).', true);
            }
            if ($newTitle === '') {
                tool_text($id, 'Il nuovo titolo non può essere vuoto.', true);
            }
            if ($newStatus !== null && !in_array($newStatus, STATI, true)) {
                tool_text($id, 'Corsia non valida. Valori ammessi: ' . implode(', ', STATI) . '.', true);
            }

            $esito = store_mutate(function (array &$s) use ($tid, $newTitle, $newStatus, $newBody, $remove, $add, $addAt, $newSez) {
                foreach ($s['tasks'] as &$t) {
                    if ((int)($t['id'] ?? 0) !== $tid) {
                        continue;
                    }
                    $now = now_iso();
                    $zidNuova = false;
                    if ($newSez !== null) {
                        if ($newSez === '') {
                            $zidNuova = null;
                        } else {
                            $zidNuova = find_sezione($s, (int)$t['project_id'], $newSez, false);
                            if ($zidNuova === null) {
                                return ['err' => 'Sezione non trovata nel progetto del task: "' . $newSez . '". Usa list_projects o create_section.'];
                            }
                        }
                    }
                    $steps = is_array($t['steps'] ?? null) ? $t['steps'] : [];
                    $tolti = 0;
                    $nonTrovati = [];
                    foreach ($remove as $r) {
                        $trovato = false;
                        foreach ($steps as $i => $x) {
                            if (norm((string)($x['text'] ?? '')) === norm($r)) {
                                array_splice($steps, $i, 1);
                                $tolti++;
                                $trovato = true;
                                break;
                            }
                        }
                        if (!$trovato) {
                            $nonTrovati[] = $r;
                        }
                    }
                    if ($nonTrovati) {
                        return ['err' => 'Step non trovati, nessuna modifica fatta: "' . implode('", "', array_map(static fn($x) => mb_substr($x, 0, 60), $nonTrovati)) . '".'];
                    }
                    $nuovi = array_map(static fn($x) => ['text' => $x, 'done' => false], $add);
                    $steps = $addAt === 'start' ? array_merge($nuovi, $steps) : array_merge($steps, $nuovi);
                    if (count($steps) > 200) {
                        return ['err' => 'Troppi step nel task (massimo 200).'];
                    }
                    $t['steps'] = array_values($steps);
                    if ($zidNuova !== false) {
                        $t['sezione_id'] = $zidNuova;
                    }
                    if ($newTitle !== null) {
                        $t['title'] = $newTitle;
                    }
                    if ($newBody !== null) {
                        $t['body'] = $newBody;
                    }
                    if ($newStatus !== null) {
                        $t['status'] = $newStatus;
                        if ($newStatus === 'in_corso' && empty($t['started_at'])) {
                            $t['started_at'] = $now;
                        }
                        $t['closed_at'] = $newStatus === 'completate' ? $now : null;
                    }
                    $t['updated'] = $now;
                    return ['ok' => true, 'title' => $t['title'], 'tolti' => $tolti, 'aggiunti' => count($nuovi), 'totale' => count($t['steps'])];
                }
                return ['err' => 'Task non trovato: id ' . $tid . '. Usa list_tasks.'];
            });
            if (isset($esito['err'])) {
                tool_text($id, $esito['err'], true);
            }
            tool_text($id, 'Aggiornato #' . $tid . ' "' . $esito['title'] . '": step tolti ' . $esito['tolti'] . ', aggiunti ' . $esito['aggiunti'] . ', totale ' . $esito['totale'] . '.');
        }

        if ($name === 'create_project') {
            $pname = isset($args['name']) && is_string($args['name']) ? trim($args['name']) : '';
            if ($pname === '' || mb_strlen($pname) > 60) {
                tool_text($id, 'Nome progetto mancante o più lungo di 60 caratteri.', true);
            }
            $esito = store_mutate(function (array &$s) use ($pname) {
                $esiste = find_project($s, $pname, false) !== null;
                find_project($s, $pname, true);
                return ['ok' => true, 'esiste' => $esiste];
            });
            tool_text($id, $esito['esiste'] ? 'Il progetto "' . $pname . '" esiste già.' : 'Creato progetto "' . $pname . '".');
        }

        if ($name === 'create_section') {
            $proj = isset($args['project']) && is_string($args['project']) ? mb_substr(trim($args['project']), 0, 80) : '';
            $nomi = [];
            foreach (array_slice(is_array($args['names'] ?? null) ? $args['names'] : [], 0, 30) as $n) {
                $n = is_string($n) ? trim($n) : '';
                if ($n !== '' && mb_strlen($n) <= 60) {
                    $nomi[] = $n;
                }
            }
            if (!$nomi) {
                tool_text($id, 'Serve almeno un nome di sezione valido (massimo 60 caratteri).', true);
            }
            $esito = store_mutate(function (array &$s) use ($proj, $nomi) {
                $pid = find_project($s, $proj, false);
                if ($pid === null) {
                    return ['err' => 'Progetto non trovato: "' . $proj . '". Usa list_projects.'];
                }
                $creati = [];
                $saltati = [];
                foreach ($nomi as $n) {
                    if (find_sezione($s, $pid, $n, false) !== null) {
                        $saltati[] = $n;
                    } else {
                        find_sezione($s, $pid, $n, true);
                        $creati[] = $n;
                    }
                }
                return ['ok' => true, 'creati' => $creati, 'saltati' => $saltati];
            });
            if (isset($esito['err'])) {
                tool_text($id, $esito['err'], true);
            }
            tool_text($id, 'Progetto ' . $proj . ': create ' . count($esito['creati']) . ' sezioni' . ($esito['creati'] ? ' (' . implode(', ', $esito['creati']) . ')' : '') . ($esito['saltati'] ? '; già presenti: ' . implode(', ', $esito['saltati']) : '') . '.');
        }

        if ($name === 'delete_task') {
            $ids = [];
            foreach (array_slice(is_array($args['ids'] ?? null) ? $args['ids'] : [], 0, 200) as $x) {
                if (is_numeric($x) && (int)$x > 0) {
                    $ids[] = (int)$x;
                }
            }
            if (!$ids) {
                tool_text($id, 'Serve almeno un id di task (vedi list_tasks).', true);
            }
            $esito = store_mutate(function (array &$s) use ($ids) {
                $tolti = [];
                $s['tasks'] = array_values(array_filter($s['tasks'], static function ($t) use ($ids, &$tolti) {
                    if (in_array((int)($t['id'] ?? 0), $ids, true)) {
                        $tolti[] = '#' . $t['id'] . ' ' . ($t['title'] ?? '');
                        return false;
                    }
                    return true;
                }));
                return ['tolti' => $tolti];
            });
            tool_text($id, $esito['tolti'] ? 'Eliminati ' . count($esito['tolti']) . " task:\n" . implode("\n", $esito['tolti']) : 'Nessun task trovato con quegli id.', !$esito['tolti']);
        }

        if ($name === 'delete_project') {
            $proj = isset($args['name']) && is_string($args['name']) ? mb_substr(trim($args['name']), 0, 80) : '';
            $esito = store_mutate(function (array &$s) use ($proj) {
                $pid = find_project($s, $proj, false);
                if ($pid === null) {
                    return ['err' => 'Progetto non trovato: "' . $proj . '". Usa list_projects.'];
                }
                $nt = count($s['tasks']);
                $s['tasks'] = array_values(array_filter($s['tasks'], static fn($t) => (int)($t['project_id'] ?? 0) !== $pid));
                $nv = count($s['voci'] ?? []);
                $s['voci'] = array_values(array_filter($s['voci'] ?? [], static fn($v) => (int)($v['project_id'] ?? 0) !== $pid));
                $s['projects'] = array_values(array_filter($s['projects'], static fn($p) => (int)$p['id'] !== $pid));
                return ['task' => $nt - count($s['tasks']), 'voci' => $nv - count($s['voci'])];
            });
            if (isset($esito['err'])) {
                tool_text($id, $esito['err'], true);
            }
            tool_text($id, 'Eliminato il progetto "' . $proj . '" con ' . $esito['task'] . ' task e ' . $esito['voci'] . ' avvisi/resoconti.');
        }

        rpc_err($id, -32602, 'Strumento sconosciuto: ' . $name);

    default:
        rpc_err($id, -32601, 'Metodo non supportato: ' . $method);
}
