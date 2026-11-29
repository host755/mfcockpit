<?php
declare(strict_types=1);

require __DIR__ . '/lib.php';

send_security_headers();
header('Cache-Control: no-store');
start_session();

function asset(string $path): string
{
    $file = __DIR__ . '/' . $path;
    return htmlspecialchars($path . '?v=' . (is_file($file) ? (string)filemtime($file) : '0'), ENT_QUOTES);
}

$authed = is_authed();
$csrf = $authed ? csrf_token() : '';
?>
<!doctype html>
<html lang="it">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="color-scheme" content="light dark">
<meta name="robots" content="noindex, nofollow">
<title>Cockpit</title>
<link rel="stylesheet" href="<?= asset('assets/app.css') ?>">
</head>
<body data-view="<?= $authed ? 'app' : 'login' ?>">
<?php if (!$authed): ?>
<main class="login">
  <form id="login-form" autocomplete="on">
    <h1>Cockpit</h1>
    <input type="text" name="username" value="marco" autocomplete="username" hidden>
    <label>Password
      <input id="login-pass" name="password" type="password" autocomplete="current-password" required autofocus>
    </label>
    <p id="login-error" class="error" role="alert" hidden></p>
    <button type="submit" class="primary">Accedi</button>
  </form>
</main>
<?php else: ?>
<div id="app" data-csrf="<?= htmlspecialchars($csrf, ENT_QUOTES) ?>">
  <header class="topbar">
    <h1>Cockpit</h1>
    <span id="meta" class="muted" aria-live="polite"></span>
    <div class="topbar-actions">
      <button type="button" id="btn-manage" class="ghost">Progetti</button>
      <button type="button" id="btn-logout" class="ghost">Esci</button>
    </div>
  </header>

  <section class="scope" aria-label="Progetto">
    <select id="scope-project" aria-label="Progetto"></select>
    <div id="scope-sez" class="chips" aria-label="Sezione"></div>
  </section>

  <p id="err" class="error" role="alert" hidden></p>

  <section aria-label="Task">
    <div id="board" class="board"></div>
  </section>

  <section class="panel" id="panel-avvisi" aria-labelledby="h-av">
    <div class="panel-head"><h2 id="h-av">Avvisi</h2></div>
    <ul id="av-list" class="av-list"></ul>
    <details id="av-closed" class="av-closed" hidden>
      <summary id="av-closed-sum"></summary>
      <ul id="av-closed-list" class="av-list"></ul>
    </details>
  </section>

  <div id="modal" class="overlay" role="dialog" aria-modal="true" aria-label="Task" hidden>
    <div class="sheet">
      <div class="sheet-head">
        <button type="button" id="m-close" class="ghost">Chiudi</button>
        <span id="m-state" class="muted"></span>
        <button type="button" id="m-save" class="primary">Salva</button>
      </div>
      <div class="sheet-body">
        <input id="m-title" type="text" maxlength="255" placeholder="Titolo" aria-label="Titolo">
        <div class="row3">
          <label>Progetto<select id="m-project"></select></label>
          <label>Sezione<select id="m-sez"></select></label>
          <label>Fascia<select id="m-status"></select></label>
        </div>
        <label>Note<textarea id="m-body" rows="5" placeholder="Note del task"></textarea></label>
        <div class="steps">
          <div class="steps-head"><span>Step</span><span id="m-steps-count" class="muted"></span></div>
          <ul id="m-steps" class="steps-list"></ul>
          <form id="m-step-add" class="step-add" autocomplete="off">
            <input id="m-step-input" type="text" maxlength="500" placeholder="Aggiungi step" aria-label="Nuovo step">
            <button type="submit">Aggiungi</button>
          </form>
        </div>
        <p id="m-times" class="muted"></p>
        <div class="sheet-foot"><button type="button" id="m-delete" class="danger">Elimina task</button></div>
      </div>
    </div>
  </div>

  <div id="manage" class="overlay" role="dialog" aria-modal="true" aria-label="Progetti" hidden>
    <div class="sheet">
      <div class="sheet-head">
        <button type="button" id="g-close" class="ghost">Chiudi</button>
        <span class="muted">Progetti e sezioni</span>
        <span></span>
      </div>
      <div class="sheet-body">
        <form id="g-add" class="step-add" autocomplete="off">
          <input id="g-new" type="text" maxlength="60" placeholder="Nuovo progetto" aria-label="Nome nuovo progetto">
          <button type="submit" class="primary">Crea</button>
        </form>
        <div id="g-list"></div>
      </div>
    </div>
  </div>

  <div id="toast" class="toast" role="status" hidden></div>
</div>
<script src="vendor/sortable.min.js"></script>
<?php endif; ?>
<script src="<?= asset('assets/app.js') ?>"></script>
</body>
</html>
