'use strict';

(() => {
  // ---------- utilità ----------
  const $ = (s, r = document) => r.querySelector(s);

  function h(tag, props, ...kids) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(props || {})) {
      if (v === null || v === undefined || v === false) continue;
      if (k === 'class') n.className = v;
      else if (k === 'text') n.textContent = v;
      else if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
      else if (k === 'checked' || k === 'value' || k === 'disabled') n[k] = v;
      else n.setAttribute(k, v === true ? '' : String(v));
    }
    for (const c of kids.flat()) {
      if (c === null || c === undefined || c === false) continue;
      n.append(c.nodeType ? c : document.createTextNode(String(c)));
    }
    return n;
  }

  const fmtDay = (s) => {
    const m = /^(\d{4})-(\d{2})-(\d{2})/.exec(s || '');
    return m ? m[3] + '/' + m[2] + '/' + m[1] : '';
  };
  const fmtDT = (s) => {
    const d = new Date(s);
    if (!s || isNaN(d)) return '';
    const p = (x) => String(x).padStart(2, '0');
    return p(d.getDate()) + '/' + p(d.getMonth() + 1) + '/' + d.getFullYear() + ' ' + p(d.getHours()) + ':' + p(d.getMinutes());
  };
  const lsGet = (k, d) => { try { const v = localStorage.getItem(k); return v === null ? d : JSON.parse(v); } catch (_) { return d; } };
  const lsSet = (k, v) => { try { localStorage.setItem(k, JSON.stringify(v)); } catch (_) { /* non disponibile */ } };

  // ---------- accesso ----------
  if (document.body.dataset.view === 'login') {
    const form = $('#login-form');
    const err = $('#login-error');
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      err.hidden = true;
      try {
        const res = await fetch('api.php?action=login', {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ password: $('#login-pass').value }),
        });
        const j = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(j.errore || 'Accesso non riuscito.');
        location.reload();
      } catch (ex) {
        err.textContent = ex.message;
        err.hidden = false;
      }
    });
    return;
  }

  // ---------- app ----------
  const LANES = [
    { key: 'brainstorming', label: 'Brainstorming' },
    { key: 'in_attesa', label: 'Da fare' },
    { key: 'in_corso', label: 'In corso' },
    { key: 'completate', label: 'Completate' },
  ];
  const DONE_LIMIT = 8;

  let csrf = $('#app').dataset.csrf;
  let state = { projects: [], tasks: [], voci: [], generato: null };
  let sig = '';
  let scope = lsGet('ck.scope', { p: 'all', z: null });
  let dragging = false;
  let showAllDone = false;
  let sortables = [];
  let draft = null;
  
  async function api(action, body) {
    const post = body !== undefined;
    const res = await fetch('api.php?action=' + encodeURIComponent(action), {
      method: post ? 'POST' : 'GET',
      credentials: 'same-origin',
      cache: 'no-store',
      headers: post ? { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf } : { Accept: 'application/json' },
      body: post ? JSON.stringify(body) : undefined,
    });
    if (res.status === 401) { location.reload(); throw new Error('Sessione scaduta'); }
    const j = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(j.errore || 'Errore ' + res.status);
    return j;
  }

  function toast(msg) {
    const t = $('#toast');
    t.textContent = msg;
    t.hidden = false;
    clearTimeout(toast.t);
    toast.t = setTimeout(() => { t.hidden = true; }, 4000);
  }

  const projectById = (id) => state.projects.find((p) => Number(p.id) === Number(id));
  const sezName = (pid, zid) => {
    const p = projectById(pid);
    const z = p && p.sezioni.find((x) => Number(x.id) === Number(zid));
    return z ? z.name : '';
  };
  const labelOf = (item) => {
    const p = projectById(item.project_id);
    const z = item.sezione_id ? sezName(item.project_id, item.sezione_id) : '';
    return (p ? p.name : '?') + (z ? ' · ' + z : '');
  };
  const inScope = (item) => {
    if (scope.p !== 'all' && Number(item.project_id) !== Number(scope.p)) return false;
    if (scope.z && Number(item.sezione_id) !== Number(scope.z)) return false;
    return true;
  };
  const order = (item) => {
    const pi = state.projects.findIndex((p) => Number(p.id) === Number(item.project_id));
    const p = projectById(item.project_id);
    const zi = p ? p.sezioni.findIndex((z) => Number(z.id) === Number(item.sezione_id)) : -1;
    return pi * 1000 + (zi + 1);
  };

  // ---------- caricamento ----------
  async function load(force) {
    const s = await api('state');
    csrf = s.csrf;
    const nsig = JSON.stringify([s.projects, s.tasks, s.voci, s.generato]);
    if (!force && nsig === sig) return;
    sig = nsig;
    state = s;
    if (scope.p !== 'all' && !projectById(scope.p)) scope = { p: 'all', z: null };
    renderAll();
  }

  // ---------- disegno ----------
  function renderAll() {
    renderMeta();
    renderScope();
    renderAvvisi();
    renderBoard();
    if (!$('#manage').hidden) renderManage();
  }

  function renderMeta() {
    const m = $('#meta');
    if (!state.generato) { m.textContent = 'Avvisi non ancora caricati'; return; }
    const ore = (Date.now() - new Date(state.generato).getTime()) / 3600000;
    m.textContent = 'Avvisi aggiornati il ' + fmtDT(state.generato) + (ore > 26 ? ' (non aggiornati da oltre un giorno)' : '');
  }

  function renderScope() {
    const sel = $('#scope-project');
    sel.replaceChildren(h('option', { value: 'all', text: 'Tutti i progetti' }), ...state.projects.map((p) => h('option', { value: String(p.id), text: p.name })));
    sel.value = String(scope.p);
    const box = $('#scope-sez');
    box.replaceChildren();
    const p = scope.p === 'all' ? null : projectById(scope.p);
    box.hidden = !p || !p.sezioni.length;
    if (p && p.sezioni.length) {
      const mk = (label, z) => box.append(h('button', {
        type: 'button', class: 'chip', 'aria-pressed': String((scope.z || null) === z),
        text: label, onclick: () => { scope.z = z; lsSet('ck.scope', scope); renderAll(); },
      }));
      mk('Tutte', null);
      p.sezioni.forEach((z) => mk(z.name, Number(z.id)));
    }
  }

  function renderAvvisi() {
    const open = state.voci.filter((v) => v.tipo === 'avviso' && v.stato !== 'chiusa' && inScope(v)).sort((a, b) => String(b.data).localeCompare(String(a.data)));
    const closed = state.voci.filter((v) => v.tipo === 'avviso' && v.stato === 'chiusa' && inScope(v)).sort((a, b) => String(b.chiusa_il).localeCompare(String(a.chiusa_il)));
    const ul = $('#av-list');
    ul.replaceChildren();
    if (!open.length) ul.append(h('li', { class: 'empty', text: 'Nessun avviso aperto' }));
    open.forEach((v) => ul.append(avItem(v, false)));
    const det = $('#av-closed');
    det.hidden = !closed.length;
    $('#av-closed-sum').textContent = 'Chiusi (' + closed.length + ')';
    const cl = $('#av-closed-list');
    cl.replaceChildren(...closed.map((v) => avItem(v, true)));
  }

  function avItem(v, closed) {
    return h('li', { class: closed ? 'closed' : '' },
      h('div', { class: 'av-main' }, h('span', { class: 'lbl', text: labelOf(v) }), ' ', v.testo,
        h('span', { class: 'dt', text: closed ? ' · chiuso il ' + fmtDay(v.chiusa_il) : ' · ' + fmtDay(v.data) })),
      h('button', {
        type: 'button', class: 'ghost sm', text: closed ? 'Riapri' : 'Già risolto',
        onclick: async () => {
          try { await api(closed ? 'voce_reopen' : 'voce_close', { id: v.id }); await load(true); } catch (ex) { toast(ex.message); }
        },
      }));
  }

  function cardNode(t) {
    const done = t.steps.filter((x) => x.done).length;
    const bits = [];
    if (t.steps.length) bits.push('Step ' + done + '/' + t.steps.length);
    if (t.status === 'in_corso' && t.started_at) bits.push('dal ' + fmtDay(t.started_at));
    if (t.status === 'completate' && t.closed_at) bits.push('chiuso il ' + fmtDay(t.closed_at));
    return h('li', { class: 'card', 'data-id': t.id, tabindex: 0, onclick: () => openTask(t), onkeydown: (e) => { if (e.key === 'Enter') openTask(t); } },
      h('span', { class: 'tag', text: labelOf(t) }),
      h('div', { class: 'ttl', text: t.title }),
      bits.length ? h('div', { class: 'muted', text: bits.join(' · ') }) : null);
  }

  function renderBoard() {
    sortables.forEach((s) => s.destroy());
    sortables = [];
    const board = $('#board');
    board.replaceChildren();
    const list = state.tasks.filter(inScope);
    LANES.forEach((lane) => {
      let items = list.filter((t) => t.status === lane.key);
      const total = items.length;
      if (lane.key === 'completate') {
        items = items.slice().sort((a, b) => String(b.closed_at).localeCompare(String(a.closed_at)));
        if (!showAllDone) items = items.slice(0, DONE_LIMIT);
      }
      const ul = h('ul', { class: 'lane-list', 'data-status': lane.key }, items.map(cardNode));
      const col = h('div', { class: 'lane lane-' + lane.key },
        h('div', { class: 'lane-head' },
          h('span', { class: 'lane-name', text: lane.label }),
          h('span', { class: 'muted', text: String(total) }),
          h('button', { type: 'button', class: 'ghost add', 'aria-label': 'Nuovo task in ' + lane.label, text: '+', onclick: () => openTask(null, lane.key) })),
        ul,
        !total ? h('div', { class: 'empty', text: 'Nessun task' }) : null,
        lane.key === 'completate' && total > DONE_LIMIT
          ? h('button', { type: 'button', class: 'ghost sm more', text: showAllDone ? 'Mostra meno' : 'Mostra tutte (' + total + ')', onclick: () => { showAllDone = !showAllDone; renderBoard(); } })
          : null);
      board.append(col);
      if (window.Sortable) {
        sortables.push(window.Sortable.create(ul, {
          group: 'lanes', animation: 120, delay: 160, delayOnTouchOnly: true, ghostClass: 'ghost-card', filter: '.empty',
          onStart: () => { dragging = true; },
          onEnd: async (evt) => {
            dragging = false;
            if (evt.from === evt.to && evt.oldIndex === evt.newIndex) return;
            const next = evt.item.nextElementSibling;
            try {
              await api('task_move', { id: Number(evt.item.dataset.id), status: evt.to.dataset.status, before_id: next ? Number(next.dataset.id) : 0 });
            } catch (ex) { toast(ex.message); }
            await load(true).catch((ex) => toast(ex.message));
          },
        }));
      }
    });
  }

  // ---------- scelta progetto ----------
  $('#scope-project').addEventListener('change', (e) => {
    scope = { p: e.target.value === 'all' ? 'all' : Number(e.target.value), z: null };
    lsSet('ck.scope', scope);
    renderAll();
  });

  // ---------- finestre ----------
  const overlays = ['#modal', '#manage'].map((s) => $(s));
  const anyOpen = () => overlays.some((o) => !o.hidden);
  const show = (o) => { o.hidden = false; document.body.classList.add('noscroll'); };
  const hide = (o) => { o.hidden = true; if (!anyOpen()) document.body.classList.remove('noscroll'); };
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') overlays.filter((o) => !o.hidden).forEach(hide);
  });
  overlays.forEach((o) => o.addEventListener('click', (e) => { if (e.target === o) hide(o); }));

  // ----- task -----
  function fillSez() {
    const p = projectById(draft.project_id);
    const sel = $('#m-sez');
    sel.replaceChildren(h('option', { value: '', text: '— nessuna —' }), ...(p ? p.sezioni : []).map((z) => h('option', { value: String(z.id), text: z.name })));
    sel.value = draft.sezione_id ? String(draft.sezione_id) : '';
    if (sel.value !== (draft.sezione_id ? String(draft.sezione_id) : '')) { draft.sezione_id = null; sel.value = ''; }
  }

  function renderSteps() {
    const ul = $('#m-steps');
    ul.replaceChildren(...draft.steps.map((st, i) => h('li', { class: 'step' },
      h('input', { type: 'checkbox', checked: st.done, 'aria-label': 'Fatto', onchange: (e) => { st.done = e.target.checked; renderStepsCount(); } }),
      h('input', { type: 'text', class: 'step-text', maxlength: 500, value: st.text, 'aria-label': 'Testo dello step', oninput: (e) => { st.text = e.target.value; } }),
      h('button', { type: 'button', class: 'ghost sm', 'aria-label': 'Togli step', text: '×', onclick: () => { draft.steps.splice(i, 1); renderSteps(); } }))));
    renderStepsCount();
  }
  const renderStepsCount = () => {
    const n = draft.steps.length;
    $('#m-steps-count').textContent = n ? draft.steps.filter((x) => x.done).length + '/' + n : '';
  };

  function openTask(t, status) {
    const first = state.projects[0];
    const defP = scope.p !== 'all' ? Number(scope.p) : (first ? Number(first.id) : 0);
    draft = t
      ? { id: t.id, title: t.title, body: t.body || '', project_id: Number(t.project_id), sezione_id: t.sezione_id ? Number(t.sezione_id) : null, status: t.status, steps: t.steps.map((x) => ({ ...x })), t }
      : { id: 0, title: '', body: '', project_id: defP, sezione_id: scope.p !== 'all' && scope.z ? Number(scope.z) : null, status: status || 'brainstorming', steps: [], t: null };
    $('#m-title').value = draft.title;
    $('#m-body').value = draft.body;
    const ps = $('#m-project');
    ps.replaceChildren(...state.projects.map((p) => h('option', { value: String(p.id), text: p.name })));
    ps.value = String(draft.project_id);
    const ss = $('#m-status');
    ss.replaceChildren(...LANES.map((l) => h('option', { value: l.key, text: l.label })));
    ss.value = draft.status;
    fillSez();
    renderSteps();
    const bits = [];
    if (t) {
      bits.push('Creato il ' + fmtDay(t.created));
      if (t.started_at) bits.push('iniziato il ' + fmtDay(t.started_at));
      if (t.closed_at) bits.push('chiuso il ' + fmtDay(t.closed_at));
    }
    $('#m-times').textContent = bits.join(' · ');
    $('#m-state').textContent = t ? 'Modifica' : 'Nuovo task';
    const del = $('#m-delete');
    del.hidden = !t;
    del.textContent = 'Elimina task';
    del.dataset.armed = '';
    show($('#modal'));
    if (!t) $('#m-title').focus();
  }

  $('#m-project').addEventListener('change', (e) => { draft.project_id = Number(e.target.value); draft.sezione_id = null; fillSez(); });
  $('#m-sez').addEventListener('change', (e) => { draft.sezione_id = e.target.value ? Number(e.target.value) : null; });
  $('#m-close').addEventListener('click', () => hide($('#modal')));
  $('#m-step-add').addEventListener('submit', (e) => {
    e.preventDefault();
    const inp = $('#m-step-input');
    const v = inp.value.trim();
    if (!v) return;
    draft.steps.push({ text: v, done: false });
    inp.value = '';
    renderSteps();
    inp.focus();
  });
  $('#m-save').addEventListener('click', async () => {
    const pending = $('#m-step-input').value.trim();
    if (pending) { draft.steps.push({ text: pending, done: false }); $('#m-step-input').value = ''; }
    try {
      await api('task_save', {
        id: draft.id || undefined,
        title: $('#m-title').value,
        body: $('#m-body').value,
        project_id: draft.project_id,
        sezione_id: draft.sezione_id,
        status: $('#m-status').value,
        steps: draft.steps,
      });
      hide($('#modal'));
      await load(true);
    } catch (ex) { toast(ex.message); }
  });
  $('#m-delete').addEventListener('click', async (e) => {
    const b = e.currentTarget;
    if (!b.dataset.armed) { b.dataset.armed = '1'; b.textContent = 'Conferma eliminazione'; return; }
    try {
      await api('task_delete', { id: draft.id });
      hide($('#modal'));
      await load(true);
    } catch (ex) { toast(ex.message); }
  });

  // ----- progetti e sezioni -----
  function renderManage() {
    const box = $('#g-list');
    box.replaceChildren(...state.projects.map((p) => {
      const rename = (kind, id) => async (e) => {
        const name = e.target.value.trim();
        if (!name) return;
        try { await api('rename', { kind, id, name }); await load(true); } catch (ex) { toast(ex.message); }
      };
      const addSez = h('input', { type: 'text', maxlength: 60, placeholder: 'Nuova sezione', 'aria-label': 'Nuova sezione di ' + p.name });
      return h('div', { class: 'proj' },
        h('input', { type: 'text', class: 'proj-name', maxlength: 60, value: p.name, 'aria-label': 'Nome progetto', onchange: rename('project', p.id) }),
        h('ul', { class: 'sez-list' }, p.sezioni.map((z) => h('li', null,
          h('input', { type: 'text', maxlength: 60, value: z.name, 'aria-label': 'Nome sezione', onchange: rename('sezione', z.id) })))),
        h('form', {
          class: 'step-add', autocomplete: 'off',
          onsubmit: async (e) => {
            e.preventDefault();
            if (!addSez.value.trim()) return;
            try { await api('sezione_add', { project_id: p.id, name: addSez.value }); await load(true); } catch (ex) { toast(ex.message); }
          },
        }, addSez, h('button', { type: 'submit', text: 'Aggiungi sezione' })));
    }));
  }
  $('#btn-manage').addEventListener('click', () => { renderManage(); show($('#manage')); });
  $('#g-close').addEventListener('click', () => hide($('#manage')));
  $('#g-add').addEventListener('submit', async (e) => {
    e.preventDefault();
    const inp = $('#g-new');
    if (!inp.value.trim()) return;
    try { await api('project_add', { name: inp.value }); inp.value = ''; await load(true); } catch (ex) { toast(ex.message); }
  });
  $('#btn-logout').addEventListener('click', async () => {
    try { await api('logout', {}); } catch (_) { /* si ricarica comunque */ }
    location.reload();
  });

  // ---------- aggiornamento automatico ----------
  const tick = () => {
    if (document.hidden || dragging || anyOpen()) return;
    load(false).catch(() => {});
  };
  setInterval(tick, 60000);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) tick(); });

  load(true).catch((ex) => { const e = $('#err'); e.textContent = ex.message; e.hidden = false; });
})();
