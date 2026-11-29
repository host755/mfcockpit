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
        'description' => 'Crea un task nel cockpit di Marco, dentro un progetto esistente (e, se serve, una sua sezione). Non crea progetti né sezioni. Il titolo deve riprendere le parole di Marco. Se non indicato, il task va in "brainstorming".',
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
];

switch ($method) {
    case 'initialize':
        $supported = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
        $want = (string)($params['protocolVersion'] ?? '');
        rpc_out($id, ['result' => [
            'protocolVersion' => in_array($want, $supported, true) ? $want : '2025-06-18',
            'capabilities' => ['tools' => ['listChanged' => false]],
            'serverInfo' => ['name' => 'cockpit', 'version' => '1.0'],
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

        rpc_err($id, -32602, 'Strumento sconosciuto: ' . $name);

    default:
        rpc_err($id, -32601, 'Metodo non supportato: ' . $method);
}
