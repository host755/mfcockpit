<?php
declare(strict_types=1);

// Aggiorna resoconti e avvisi dal foglio "Cockpit dati" (CSV).
// Da chiamare da Plesk (Attività pianificate > Recupera URL):  sync.php?key=CODICE
// Colonne del foglio: tipo,progetto,testo,data,fonte,sezione

require __DIR__ . '/lib.php';

header('Content-Type: text/plain; charset=utf-8');
header('Cache-Control: no-store');
header('X-Robots-Tag: noindex');

$key = (string)(cfg()['sync_key'] ?? '');
if ($key === '' || !hash_equals($key, (string)($_GET['key'] ?? ''))) {
    http_response_code(403);
    exit("no\n");
}

$sheet = (string)(cfg()['sheet_id'] ?? '');
$url = (string)(cfg()['sheet_url_override'] ?? '') ?: ('https://docs.google.com/spreadsheets/d/' . rawurlencode($sheet) . '/export?format=csv');

$ch = curl_init($url);
curl_setopt_array($ch, [
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_FOLLOWLOCATION => true,
    CURLOPT_MAXREDIRS => 5,
    CURLOPT_TIMEOUT => 30,
]);
$csv = curl_exec($ch);
$code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
curl_close($ch);

if ($csv === false || $code !== 200 || strlen($csv) > 300000 || strpos($csv, 'tipo,progetto') !== 0) {
    http_response_code(502);
    exit("download fallito (HTTP $code)\n");
}

$fh = fopen('php://temp', 'r+');
fwrite($fh, $csv);
rewind($fh);
fgetcsv($fh); // intestazione
$rows = [];
while (($r = fgetcsv($fh)) !== false) {
    if ($r === [null] || $r === []) {
        continue;
    }
    $r = array_pad(array_map(static fn($c) => trim((string)$c), $r), 6, '');
    $rows[] = $r;
}
fclose($fh);

$stat = ['resoconti' => 0, 'avvisi_nuovi' => 0, 'avvisi_tolti' => 0];

$res = store_mutate(function (array &$s) use ($rows, &$stat) {
    $generato = null;
    $incomingAvvisi = [];
    foreach ($rows as [$tipo, $prog, $testo, $data, $fonte, $sez]) {
        if ($tipo === 'generato') {
            $generato = $data !== '' ? $data : null;
            continue;
        }
        if (!in_array($tipo, ['resoconto', 'avviso'], true) || $testo === '') {
            continue;
        }
        $pid = find_project($s, $prog, true);
        if ($pid === null) {
            continue;
        }
        $zid = $sez !== '' ? find_sezione($s, $pid, $sez, true) : null;
        $testo = mb_substr($testo, 0, 2000);

        if ($tipo === 'resoconto') {
            $id = 'r:' . $pid . '|' . ($zid ?? 0);
            $found = false;
            foreach ($s['voci'] as &$v) {
                if ($v['id'] === $id) {
                    $v['testo'] = $testo;
                    $v['data'] = $data;
                    $v['fonte'] = $fonte;
                    // la correzione manuale vale finché il documento non ne è più recente
                    if (!empty($v['manuale_il']) && $data !== '' && $data > $v['manuale_il']) {
                        $v['testo_manuale'] = null;
                        $v['manuale_il'] = null;
                    }
                    $found = true;
                    break;
                }
            }
            unset($v);
            if (!$found) {
                $s['voci'][] = ['id' => $id, 'tipo' => 'resoconto', 'project_id' => $pid, 'sezione_id' => $zid,
                    'testo' => $testo, 'testo_manuale' => null, 'manuale_il' => null, 'data' => $data, 'fonte' => $fonte];
            }
            $stat['resoconti']++;
        } else {
            $id = 'a:' . substr(sha1($pid . '|' . ($zid ?? 0) . '|' . norm($testo)), 0, 12);
            $incomingAvvisi[$id] = true;
            $found = false;
            foreach ($s['voci'] as &$v) {
                if ($v['id'] === $id) {
                    $v['data'] = $data;
                    $v['fonte'] = $fonte;
                    $found = true;
                    break;
                }
            }
            unset($v);
            if (!$found) {
                $s['voci'][] = ['id' => $id, 'tipo' => 'avviso', 'project_id' => $pid, 'sezione_id' => $zid,
                    'testo' => $testo, 'data' => $data, 'fonte' => $fonte, 'stato' => 'aperta', 'creata' => now_iso(), 'chiusa_il' => null];
                $stat['avvisi_nuovi']++;
            }
        }
    }
    // avvisi aperti che il documento non cita più: superati alla fonte, si tolgono; le chiusure si tengono 60 giorni
    $limite = gmdate('Y-m-d\TH:i:s\Z', time() - 60 * 86400);
    $keep = [];
    foreach ($s['voci'] as $v) {
        if ($v['tipo'] === 'avviso' && !isset($incomingAvvisi[$v['id']])) {
            if (($v['stato'] ?? 'aperta') === 'aperta') {
                $stat['avvisi_tolti']++;
                continue;
            }
            if (!empty($v['chiusa_il']) && $v['chiusa_il'] < $limite) {
                continue;
            }
        }
        $keep[] = $v;
    }
    $s['voci'] = $keep;
    if ($generato !== null) {
        $s['generato'] = $generato;
    }
    return ['ok' => true];
});

echo 'ok ' . $stat['resoconti'] . ' resoconti, ' . $stat['avvisi_nuovi'] . ' avvisi nuovi, ' . $stat['avvisi_tolti'] . " avvisi tolti\n";
