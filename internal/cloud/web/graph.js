(() => {
  const SVG_NS = 'http://www.w3.org/2000/svg';
  const ORIGIN_COLORS = {
    upstream: '#58a6ff',
    company_patch: '#f59e0b',
    internal: '#bc8cff',
  };
  const STATUS_COLORS = {
    open: '#f85149',
    patched: '#d29922',
    closed: '#3fb950',
    unknown: '#8b949e',
  };
  const REL_STYLES = {
    blocks: { color: '#f85149', dash: '' },
    caused_by: { color: '#f85149', dash: '' },
    depends_on: { color: '#8b949e', dash: '' },
    patched_by: { color: '#f59e0b', dash: '6,4' },
    duplicate_of: { color: '#8b949e', dash: '2,4' },
    relates_to: { color: '#58a6ff', dash: '4,4' },
  };
  const ALL_RELATIONS = ['blocks', 'depends_on', 'caused_by', 'duplicate_of', 'patched_by', 'relates_to'];

  const state = {
    layout: null,
    selectedId: null,
    hoveredId: null,
    rootId: '',
    unblocked: new Set(),
    viewBox: { x: 0, y: 0, w: 900, h: 480 },
    dragging: false,
    dragStart: { x: 0, y: 0, vx: 0, vy: 0 },
  };

  function el(tag, attrs, parent) {
    const node = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        node.setAttribute(k, String(v));
      }
    }
    if (parent) parent.appendChild(node);
    return node;
  }

  function safeHTTPURL(raw) {
    if (!raw) return '';
    const trimmed = String(raw).trim();
    if (trimmed.startsWith('https://') || trimmed.startsWith('http://')) {
      return trimmed;
    }
    return '';
  }

  function shortId(id) {
    return id && id.length > 8 ? id.slice(0, 8) : (id || '');
  }

  function clip(str, max) {
    const s = String(str || '').trim();
    return s.length > max ? s.slice(0, max - 3) + '...' : s;
  }

  function getFilters() {
    const q = (document.getElementById('bug-filter-q')?.value || '').trim().toLowerCase();
    const origin = document.getElementById('bug-filter-origin')?.value || '';
    const status = document.getElementById('bug-filter-status')?.value || '';
    return { q, origin, status };
  }

  function matchesFilter(bug, f) {
    if (f.origin && bug.origin !== f.origin) return false;
    if (f.status && bug.status !== f.status) return false;
    if (f.q) {
      const hay = ((bug.package || '') + ' ' + (bug.title || '') + ' ' + (bug.id || '') + ' ' + (bug.tags || []).join(' ')).toLowerCase();
      if (!hay.includes(f.q)) return false;
    }
    return true;
  }

  function connectedSet(anchorId) {
    const set = new Set();
    if (!anchorId || !state.layout) return set;
    set.add(anchorId);
    const edges = state.layout.edges || [];
    const queue = [anchorId];
    while (queue.length > 0) {
      const cur = queue.shift();
      for (const e of edges) {
        if (e.from_id === cur && !set.has(e.to_id)) {
          set.add(e.to_id);
          queue.push(e.to_id);
        }
        if (e.to_id === cur && !set.has(e.from_id)) {
          set.add(e.from_id);
          queue.push(e.from_id);
        }
      }
    }
    return set;
  }

  function setStatusText(msg) {
    const box = document.getElementById('bug-graph-status');
    if (box) box.textContent = msg;
  }

  async function loadBugGraph(rootId) {
    if (typeof rootId === 'string') {
      state.rootId = rootId;
    }
    const qs = new URLSearchParams({ format: 'layout' });
    if (state.rootId) qs.set('root', state.rootId);
    setStatusText('Loading graph...');
    try {
      const res = await fetch('/api/v1/bugs/graph?' + qs.toString(), { headers: getHeaders() });
      if (!res.ok) {
        const err = await res.text();
        setStatusText('Error: ' + err);
        return;
      }
      state.layout = await res.json();
      const count = (state.layout.nodes || []).length;
      const edgeCount = (state.layout.edges || []).length;
      const cycleNote = state.layout.has_cycle ? ' (cycle detected)' : '';
      const rootNote = state.rootId ? ' · root ' + shortId(state.rootId) : '';
      setStatusText(count + ' bug' + (count === 1 ? '' : 's') + ', ' + edgeCount + ' edge' + (edgeCount === 1 ? '' : 's') + rootNote + cycleNote);

      const clearRootBtn = document.getElementById('btn-bug-clear-root');
      if (clearRootBtn) clearRootBtn.style.display = state.rootId ? 'inline-block' : 'none';

      fitBugGraph();
      renderBugGraph();
      if (state.selectedId) {
        const stillExists = (state.layout.nodes || []).some(n => n.id === state.selectedId);
        if (stillExists) renderInspector(state.selectedId);
        else closeInspector();
      }
    } catch (err) {
      setStatusText('Network error: ' + err.message);
    }
  }

  function fitBugGraph() {
    const svg = document.getElementById('bug-graph-svg');
    if (!svg || !state.layout || !(state.layout.nodes || []).length) {
      state.viewBox = { x: 0, y: 0, w: 800, h: 360 };
      applyViewBox();
      return;
    }
    const w = Math.max(state.layout.width || 800, 640);
    const h = Math.max(state.layout.height || 360, 280);
    state.viewBox = { x: 0, y: 0, w, h };
    applyViewBox();
  }

  function applyViewBox() {
    const svg = document.getElementById('bug-graph-svg');
    if (!svg) return;
    const vb = state.viewBox;
    svg.setAttribute('viewBox', `${vb.x} ${vb.y} ${vb.w} ${vb.h}`);
  }

  function renderBugGraph() {
    const svg = document.getElementById('bug-graph-svg');
    const empty = document.getElementById('bug-graph-empty');
    if (!svg) return;

    svg.innerHTML = '';
    const layout = state.layout;
    if (!layout || !layout.nodes || layout.nodes.length === 0) {
      if (empty) empty.style.display = 'flex';
      return;
    }
    if (empty) empty.style.display = 'none';

    const filters = getFilters();
    const anchor = state.hoveredId || state.selectedId;
    const activeChain = anchor ? connectedSet(anchor) : null;

    const defs = el('defs', {}, svg);
    for (const rel of ALL_RELATIONS) {
      const style = REL_STYLES[rel] || { color: '#8b949e' };
      const marker = el('marker', {
        id: 'bg-arrow-' + rel,
        markerWidth: 10,
        markerHeight: 7,
        refX: 9,
        refY: 3.5,
        orient: 'auto',
      }, defs);
      el('polygon', { points: '0 0, 10 3.5, 0 7', fill: style.color }, marker);
    }

    const edgeGroup = el('g', { class: 'bg-edges' }, svg);
    for (const e of (layout.edges || [])) {
      if (!e.points || e.points.length !== 4) continue;
      const [p0, p1, p2, p3] = e.points;
      const st = REL_STYLES[e.relation] || { color: '#8b949e', dash: '' };
      const dimmed = activeChain && !(activeChain.has(e.from_id) && activeChain.has(e.to_id));
      const d = `M ${p0.x} ${p0.y} C ${p1.x} ${p1.y}, ${p2.x} ${p2.y}, ${p3.x} ${p3.y}`;
      const attrs = {
        d,
        fill: 'none',
        stroke: st.color,
        'stroke-width': e.is_back_edge ? 1.8 : 1.6,
        'marker-end': `url(#bg-arrow-${e.relation})`,
        opacity: dimmed ? 0.16 : 0.92,
      };
      if (st.dash) attrs['stroke-dasharray'] = st.dash;
      el('path', attrs, edgeGroup);

      const lx = Math.round((p0.x + p3.x) / 2);
      const ly = e.is_back_edge ? p1.y - 6 : Math.round((p1.y + p2.y) / 2) - 6;
      const label = el('text', {
        x: lx,
        y: ly,
        'text-anchor': 'middle',
        fill: st.color,
        'font-size': 10,
        'font-family': 'ui-monospace, monospace',
        opacity: dimmed ? 0.16 : 0.95,
      }, edgeGroup);
      label.textContent = e.relation;
    }

    const nodeGroup = el('g', { class: 'bg-nodes' }, svg);
    for (const n of layout.nodes) {
      const b = n.bug;
      const oc = ORIGIN_COLORS[b.origin] || '#58a6ff';
      const sc = STATUS_COLORS[b.status] || '#8b949e';
      const filteredOut = !matchesFilter(b, filters);
      const chainDim = activeChain && !activeChain.has(n.id);
      const isSelected = state.selectedId === n.id;
      const isUnblocked = state.unblocked.has(n.id);

      const g = el('g', {
        class: 'bg-node' + (isSelected ? ' selected' : '') + (isUnblocked ? ' unblocked' : ''),
        transform: `translate(${n.x}, ${n.y})`,
        opacity: (filteredOut || chainDim) ? 0.24 : 1,
      }, nodeGroup);

      el('rect', {
        width: n.width,
        height: n.height,
        rx: 8,
        fill: '#161b22',
        stroke: isUnblocked ? '#3fb950' : (isSelected ? oc : '#30363d'),
        'stroke-width': (isSelected || isUnblocked) ? 2.4 : 1.4,
      }, g);

      el('rect', {
        x: 0,
        y: 0,
        width: 5,
        height: n.height,
        rx: 2,
        fill: oc,
      }, g);

      el('circle', { cx: 18, cy: 20, r: 4, fill: sc }, g);

      const pkgText = el('text', {
        x: 28,
        y: 24,
        fill: '#f0f6fc',
        'font-size': 12,
        'font-weight': 600,
        'font-family': 'system-ui, -apple-system, sans-serif',
      }, g);
      pkgText.textContent = clip(b.package, 21);

      const idText = el('text', {
        x: n.width - 10,
        y: 24,
        'text-anchor': 'end',
        fill: '#8b949e',
        'font-size': 10,
        'font-family': 'ui-monospace, monospace',
      }, g);
      idText.textContent = shortId(n.id);

      const titleText = el('text', {
        x: 14,
        y: 45,
        fill: '#c9d1d9',
        'font-size': 11,
        'font-family': 'system-ui, -apple-system, sans-serif',
      }, g);
      titleText.textContent = clip(b.title, 33);

      const metaText = el('text', {
        x: 14,
        y: 64,
        fill: oc,
        'font-size': 10,
        'font-family': 'ui-monospace, monospace',
      }, g);
      metaText.textContent = (b.origin || 'upstream') + ' / ' + (b.status || 'open') + (isUnblocked ? ' · UNBLOCKED' : '');

      g.addEventListener('mouseenter', () => {
        state.hoveredId = n.id;
        renderBugGraph();
      });
      g.addEventListener('mouseleave', () => {
        state.hoveredId = null;
        renderBugGraph();
      });
      g.addEventListener('click', (ev) => {
        ev.stopPropagation();
        state.selectedId = n.id;
        renderBugGraph();
        renderInspector(n.id);
      });
    }
  }

  function closeInspector() {
    state.selectedId = null;
    const panel = document.getElementById('bug-inspector');
    if (panel) panel.style.display = 'none';
    renderBugGraph();
  }

  function renderInspector(id) {
    const panel = document.getElementById('bug-inspector');
    const body = document.getElementById('bug-inspector-body');
    if (!panel || !body || !state.layout) return;

    const node = (state.layout.nodes || []).find(n => n.id === id);
    if (!node) {
      closeInspector();
      return;
    }
    const b = node.bug;
    const byID = {};
    for (const n of state.layout.nodes) byID[n.id] = n.bug;

    const outgoing = (state.layout.edges || []).filter(e => e.from_id === id);
    const incoming = (state.layout.edges || []).filter(e => e.to_id === id);

    const url = safeHTTPURL(b.upstream_url);
    const urlHtml = url
      ? `<a href="${escapeHTML(url)}" target="_blank" rel="noopener" style="color:var(--accent);word-break:break-all;">${escapeHTML(url)}</a>`
      : (b.upstream_url ? `<span>${escapeHTML(b.upstream_url)}</span>` : '<span style="color:var(--muted);">None</span>');

    const statusOptions = ['open', 'patched', 'closed', 'unknown']
      .map(s => `<option value="${s}"${b.status === s ? ' selected' : ''}>${s}</option>`)
      .join('');

    const otherNodes = (state.layout.nodes || [])
      .filter(n => n.id !== id)
      .map(n => `<option value="${escapeHTML(n.id)}">${escapeHTML(n.bug.package)} — ${escapeHTML(clip(n.bug.title, 28))} (${shortId(n.id)})</option>`)
      .join('');

    const relOptions = ALL_RELATIONS.map(r => `<option value="${r}">${r}</option>`).join('');

    const renderEdgeRow = (e, dir) => {
      const otherId = dir === 'out' ? e.to_id : e.from_id;
      const other = byID[otherId];
      const label = other ? `${other.package}: ${clip(other.title, 26)}` : shortId(otherId);
      const fromId = e.from_id;
      const toId = e.to_id;
      return `<div class="bg-edge-row">
        <div>
          <span class="badge">${escapeHTML(e.relation)}</span>
          <a href="#" class="bg-jump-link" data-jump="${escapeHTML(otherId)}">${escapeHTML(label)}</a>
        </div>
        <button class="btn btn-discard bg-unlink-btn" style="padding:2px 6px;font-size:0.7rem;" data-from="${escapeHTML(fromId)}" data-to="${escapeHTML(toId)}" data-rel="${escapeHTML(e.relation)}">Unlink</button>
      </div>`;
    };

    body.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:8px;margin-bottom:10px;">
        <div>
          <div style="font-size:0.75rem;color:var(--muted);font-family:ui-monospace,monospace;">${escapeHTML(b.id)}</div>
          <h3 style="margin:2px 0 0 0;color:var(--heading);font-size:1rem;">${escapeHTML(b.package)}</h3>
        </div>
        <span class="badge">${escapeHTML(b.origin)}</span>
      </div>
      <div style="font-size:0.9rem;margin-bottom:12px;color:var(--heading);">${escapeHTML(b.title)}</div>
      ${b.summary ? `<pre style="white-space:pre-wrap;margin:0 0 12px 0;font-size:0.8rem;">${escapeHTML(b.summary)}</pre>` : ''}
      <div style="font-size:0.8rem;margin-bottom:12px;">
        <div style="color:var(--muted);margin-bottom:2px;">Upstream URL</div>
        ${urlHtml}
      </div>
      ${b.patch_id ? `<div style="font-size:0.8rem;margin-bottom:12px;"><span style="color:var(--muted);">Patch ID:</span> <code>${escapeHTML(b.patch_id)}</code></div>` : ''}
      <div style="margin-bottom:14px;">
        <label style="display:block;font-size:0.75rem;color:var(--muted);margin-bottom:4px;">Status</label>
        <div style="display:flex;gap:8px;">
          <select id="bg-status-select" style="flex:1;padding:6px;background:var(--bg);border:1px solid var(--border);border-radius:6px;color:var(--text);">
            ${statusOptions}
          </select>
          <button class="btn btn-inspect" id="bg-save-status">Update</button>
        </div>
      </div>
      <div style="margin-bottom:14px;">
        <div style="font-size:0.75rem;color:var(--muted);margin-bottom:4px;">Outgoing (${outgoing.length})</div>
        ${outgoing.length ? outgoing.map(e => renderEdgeRow(e, 'out')).join('') : '<div style="font-size:0.8rem;color:var(--muted);">None</div>'}
      </div>
      <div style="margin-bottom:14px;">
        <div style="font-size:0.75rem;color:var(--muted);margin-bottom:4px;">Incoming (${incoming.length})</div>
        ${incoming.length ? incoming.map(e => renderEdgeRow(e, 'in')).join('') : '<div style="font-size:0.8rem;color:var(--muted);">None</div>'}
      </div>
      ${otherNodes ? `
      <div style="border-top:1px solid var(--border);padding-top:12px;margin-bottom:14px;">
        <div style="font-size:0.75rem;color:var(--muted);margin-bottom:6px;">Add Dependency Edge</div>
        <select id="bg-link-rel" style="width:100%;margin-bottom:6px;padding:6px;background:var(--bg);border:1px solid var(--border);border-radius:6px;color:var(--text);">${relOptions}</select>
        <select id="bg-link-target" style="width:100%;margin-bottom:6px;padding:6px;background:var(--bg);border:1px solid var(--border);border-radius:6px;color:var(--text);">${otherNodes}</select>
        <input id="bg-link-note" type="text" placeholder="Optional note" style="width:100%;box-sizing:border-box;margin-bottom:6px;padding:6px;background:var(--bg);border:1px solid var(--border);border-radius:6px;color:var(--text);font-size:0.8rem;">
        <button class="btn btn-approve" id="bg-add-link" style="width:100%;">Link Bug</button>
      </div>` : ''}
      <div style="display:flex;gap:8px;border-top:1px solid var(--border);padding-top:12px;">
        <button class="btn btn-inspect" id="bg-focus-root" style="flex:1;">Focus Chain</button>
        <button class="btn btn-discard" id="bg-delete-bug">Delete</button>
      </div>
    `;

    panel.style.display = 'flex';

    body.querySelectorAll('.bg-jump-link').forEach(a => {
      a.addEventListener('click', (ev) => {
        ev.preventDefault();
        const target = a.getAttribute('data-jump');
        state.selectedId = target;
        renderBugGraph();
        renderInspector(target);
      });
    });

    body.querySelectorAll('.bg-unlink-btn').forEach(btn => {
      btn.addEventListener('click', async () => {
        const res = await fetch('/api/v1/bugs/' + encodeURIComponent(btn.dataset.from) + '/links', {
          method: 'DELETE',
          headers: Object.assign({ 'Content-Type': 'application/json' }, getHeaders()),
          body: JSON.stringify({ target_id: btn.dataset.to, relation: btn.dataset.rel }),
        });
        if (!res.ok) alert('Unlink failed: ' + await res.text());
        await loadBugGraph();
      });
    });

    document.getElementById('bg-save-status')?.addEventListener('click', async () => {
      const status = document.getElementById('bg-status-select').value;
      const res = await fetch('/api/v1/bugs/' + encodeURIComponent(id), {
        method: 'PATCH',
        headers: Object.assign({ 'Content-Type': 'application/json' }, getHeaders()),
        body: JSON.stringify({ status }),
      });
      if (!res.ok) alert('Status update failed: ' + await res.text());
      await loadBugGraph();
    });

    document.getElementById('bg-add-link')?.addEventListener('click', async () => {
      const relation = document.getElementById('bg-link-rel').value;
      const target_id = document.getElementById('bg-link-target').value;
      const note = document.getElementById('bg-link-note').value.trim();
      const res = await fetch('/api/v1/bugs/' + encodeURIComponent(id) + '/links', {
        method: 'POST',
        headers: Object.assign({ 'Content-Type': 'application/json' }, getHeaders()),
        body: JSON.stringify({ target_id, relation, note }),
      });
      if (!res.ok) alert('Link failed: ' + await res.text());
      await loadBugGraph();
    });

    document.getElementById('bg-focus-root')?.addEventListener('click', () => loadBugGraph(id));

    document.getElementById('bg-delete-bug')?.addEventListener('click', async () => {
      if (!confirm('Delete tracked bug ' + shortId(id) + ' and strip its edges?')) return;
      const res = await fetch('/api/v1/bugs/' + encodeURIComponent(id), {
        method: 'DELETE',
        headers: getHeaders(),
      });
      if (!res.ok) {
        alert('Delete failed: ' + await res.text());
        return;
      }
      closeInspector();
      await loadBugGraph('');
    });
  }

  async function checkTrackedBugsUpstream() {
    setStatusText('Checking upstream issue states...');
    try {
      const res = await fetch('/api/v1/bugs/check', { method: 'POST', headers: getHeaders() });
      if (!res.ok) {
        setStatusText('Check failed: ' + await res.text());
        return;
      }
      const results = await res.json();
      state.unblocked.clear();
      let changed = 0;
      for (const r of (results || [])) {
        if (r.changed) changed++;
        for (const uid of (r.unblocked_ids || [])) state.unblocked.add(uid);
      }
      await loadBugGraph();
      const ub = state.unblocked.size;
      setStatusText(`Checked ${results.length} bug(s): ${changed} changed` + (ub ? `, ${ub} UNBLOCKED` : ''));
    } catch (err) {
      setStatusText('Network error: ' + err.message);
    }
  }

  async function syncBugsFromPatches() {
    setStatusText('Syncing from patches.json...');
    try {
      const res = await fetch('/api/v1/bugs/sync-patches', { method: 'POST', headers: getHeaders() });
      if (!res.ok) {
        setStatusText('Sync failed: ' + await res.text());
        return;
      }
      const out = await res.json();
      await loadBugGraph();
      setStatusText(`Synced ${(out.added || []).length} new node(s), ${out.linked || 0} link(s)`);
    } catch (err) {
      setStatusText('Network error: ' + err.message);
    }
  }

  async function exportGraphFormat(fmt) {
    const qs = new URLSearchParams({ format: fmt });
    if (state.rootId) qs.set('root', state.rootId);
    const res = await fetch('/api/v1/bugs/graph?' + qs.toString(), { headers: getHeaders() });
    if (!res.ok) {
      alert('Export failed: ' + await res.text());
      return;
    }
    const text = await res.text();
    const mime = fmt === 'svg' ? 'image/svg+xml' : 'text/plain';
    const blob = new Blob([text], { type: mime });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'bugrouter-graph.' + (fmt === 'svg' ? 'svg' : 'mmd');
    a.click();
    URL.revokeObjectURL(a.href);
  }

  function openAddBugModal() {
    const modal = document.getElementById('add-bug-modal');
    if (modal) modal.style.display = 'flex';
  }

  function closeAddBugModal() {
    const modal = document.getElementById('add-bug-modal');
    if (modal) modal.style.display = 'none';
  }

  async function submitNewBug() {
    const payload = {
      package: document.getElementById('bug-in-pkg').value.trim(),
      title: document.getElementById('bug-in-title').value.trim(),
      origin: document.getElementById('bug-in-origin').value,
      status: document.getElementById('bug-in-status').value,
      upstream_url: document.getElementById('bug-in-url').value.trim(),
      summary: document.getElementById('bug-in-summary').value.trim(),
    };
    const tagsRaw = document.getElementById('bug-in-tags').value.trim();
    if (tagsRaw) payload.tags = tagsRaw.split(',').map(s => s.trim()).filter(Boolean);

    if (!payload.package || !payload.title) {
      alert('Package and title are required.');
      return;
    }
    const res = await fetch('/api/v1/bugs', {
      method: 'POST',
      headers: Object.assign({ 'Content-Type': 'application/json' }, getHeaders()),
      body: JSON.stringify(payload),
    });
    if (!res.ok) {
      alert('Add bug failed: ' + await res.text());
      return;
    }
    closeAddBugModal();
    document.getElementById('bug-in-pkg').value = '';
    document.getElementById('bug-in-title').value = '';
    document.getElementById('bug-in-url').value = '';
    document.getElementById('bug-in-summary').value = '';
    document.getElementById('bug-in-tags').value = '';
    await loadBugGraph();
  }

  function switchTab(tab) {
    const control = document.getElementById('tab-control-plane');
    const graph = document.getElementById('tab-bug-graph');
    const btnControl = document.getElementById('nav-tab-control');
    const btnGraph = document.getElementById('nav-tab-graph');
    const isGraph = tab === 'graph';
    if (control) control.style.display = isGraph ? 'none' : 'block';
    if (graph) graph.style.display = isGraph ? 'block' : 'none';
    if (btnControl) btnControl.classList.toggle('active', !isGraph);
    if (btnGraph) btnGraph.classList.toggle('active', isGraph);
    if (isGraph) loadBugGraph();
  }

  function initPanZoom() {
    const svg = document.getElementById('bug-graph-svg');
    if (!svg) return;

    svg.addEventListener('wheel', (ev) => {
      ev.preventDefault();
      const factor = ev.deltaY > 0 ? 1.12 : 0.89;
      const rect = svg.getBoundingClientRect();
      const mx = ((ev.clientX - rect.left) / rect.width) * state.viewBox.w + state.viewBox.x;
      const my = ((ev.clientY - rect.top) / rect.height) * state.viewBox.h + state.viewBox.y;
      const nw = Math.max(240, Math.min(4800, state.viewBox.w * factor));
      const nh = Math.max(160, Math.min(3600, state.viewBox.h * factor));
      state.viewBox.x = mx - ((ev.clientX - rect.left) / rect.width) * nw;
      state.viewBox.y = my - ((ev.clientY - rect.top) / rect.height) * nh;
      state.viewBox.w = nw;
      state.viewBox.h = nh;
      applyViewBox();
    }, { passive: false });

    svg.addEventListener('mousedown', (ev) => {
      if (ev.target !== svg) return;
      state.dragging = true;
      state.dragStart = { x: ev.clientX, y: ev.clientY, vx: state.viewBox.x, vy: state.viewBox.y };
    });

    window.addEventListener('mousemove', (ev) => {
      if (!state.dragging) return;
      const rect = svg.getBoundingClientRect();
      if (!rect.width || !rect.height) return;
      const dx = ((ev.clientX - state.dragStart.x) / rect.width) * state.viewBox.w;
      const dy = ((ev.clientY - state.dragStart.y) / rect.height) * state.viewBox.h;
      state.viewBox.x = state.dragStart.vx - dx;
      state.viewBox.y = state.dragStart.vy - dy;
      applyViewBox();
    });

    window.addEventListener('mouseup', () => { state.dragging = false; });

    svg.addEventListener('click', (ev) => {
      if (ev.target === svg) closeInspector();
    });
  }

  window.switchTab = switchTab;
  window.loadBugGraph = loadBugGraph;
  window.fitBugGraph = fitBugGraph;
  window.closeInspector = closeInspector;
  window.checkTrackedBugsUpstream = checkTrackedBugsUpstream;
  window.syncBugsFromPatches = syncBugsFromPatches;
  window.exportGraphFormat = exportGraphFormat;
  window.openAddBugModal = openAddBugModal;
  window.closeAddBugModal = closeAddBugModal;
  window.submitNewBug = submitNewBug;

  document.addEventListener('DOMContentLoaded', () => {
    initPanZoom();
    ['bug-filter-q', 'bug-filter-origin', 'bug-filter-status'].forEach(id => {
      const node = document.getElementById(id);
      if (node) node.addEventListener(id === 'bug-filter-q' ? 'input' : 'change', renderBugGraph);
    });
  });
})();
