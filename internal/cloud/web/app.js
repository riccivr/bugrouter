    const PRESETS = [
      { name: 'stripe', title: 'Stripe', repo: 'https://github.com/stripe/stripe-node', tracker: 'https://github.com/stripe/stripe-node/issues', protocol: 'github' },
      { name: 'supabase', title: 'Supabase', repo: 'https://github.com/supabase/supabase', tracker: 'https://github.com/supabase/supabase/issues', protocol: 'github' },
      { name: 'auth0', title: 'Auth0', repo: 'https://github.com/auth0/node-auth0', tracker: 'https://github.com/auth0/node-auth0/issues', protocol: 'github' },
      { name: 'prisma', title: 'Prisma', repo: 'https://github.com/prisma/prisma', tracker: 'https://github.com/prisma/prisma/issues', protocol: 'github' },
      { name: 'nextjs', title: 'Next.js', repo: 'https://github.com/vercel/next.js', tracker: 'https://github.com/vercel/next.js/issues', protocol: 'github' },
      { name: 'remix', title: 'Remix', repo: 'https://github.com/remix-run/remix', tracker: 'https://github.com/remix-run/remix/issues', protocol: 'github' },
      { name: 'redis', title: 'Redis', repo: 'https://github.com/redis/redis', tracker: 'https://github.com/redis/redis/issues', protocol: 'github' },
      { name: 'postgres', title: 'Postgres', repo: 'https://github.com/postgres/postgres', tracker: 'https://github.com/postgres/postgres/issues', protocol: 'github' },
      { name: 'ffmpeg', title: 'FFmpeg', repo: 'https://git.ffmpeg.org/ffmpeg.git', tracker: 'https://trac.ffmpeg.org', protocol: 'custom' },
      { name: 'blender', title: 'Blender', repo: 'https://projects.blender.org/blender/blender', tracker: 'https://projects.blender.org/blender/blender/issues', protocol: 'gitea' }
    ];

    let currentDrafts = [];
    let currentServices = [];
    let currentPatches = [];
    let currentParked = [];

    function getToken() {
      return sessionStorage.getItem('bugrouter_token') || '';
    }

    function saveToken(val) {
      sessionStorage.setItem('bugrouter_token', val.trim());
    }

    const storedToken = getToken();
    if (storedToken) {
      const tokenInput = document.getElementById('auth-token');
      if (tokenInput) tokenInput.value = storedToken;
    }

    function getHeaders() {
      const headers = { 'X-Bugrouter-Request': '1' };
      const tok = getToken();
      if (tok) {
        headers['Authorization'] = 'Bearer ' + tok;
      }
      return headers;
    }

    async function fetchPatches() {
      try {
        const res = await fetch('/api/v1/patches', { headers: getHeaders() });
        if (res.ok) {
          currentPatches = await res.json();
          renderPatches();
        }
      } catch (err) {
        console.error('fetch patches error', err);
      }
    }

    async function scanWorkspacePatches() {
      try {
        const res = await fetch('/api/v1/patches/scan', {
          method: 'POST',
          headers: getHeaders()
        });
        if (res.ok) {
          await fetchPatches();
        } else {
          const err = await res.text();
          alert('Scan workspace patches failed: ' + err);
        }
      } catch (err) {
        alert('Network error: ' + err.message);
      }
    }

    async function checkPatchesStatus() {
      try {
        const res = await fetch('/api/v1/patches/check', {
          method: 'POST',
          headers: getHeaders()
        });
        if (res.ok) {
          const results = await res.json();
          renderPatches(results);
        } else {
          const err = await res.text();
          alert('Check upstream patches failed: ' + err);
        }
      } catch (err) {
        alert('Network error: ' + err.message);
      }
    }

    function renderPatches(statusResults) {
      const container = document.getElementById('patches-container');
      const tbody = document.getElementById('patches-tbody');
      const badge = document.getElementById('patches-badge');
      if (!container || !tbody) return;

      const items = statusResults || (currentPatches ? currentPatches.map(p => ({ patch: p })) : []);
      if (!items || items.length === 0) {
        container.style.display = 'none';
        return;
      }

      container.style.display = 'block';
      let readyCount = 0;
      items.forEach(r => { if (r.can_revert) readyCount++; });
      if (badge) badge.textContent = items.length + ' Active' + (readyCount > 0 ? ' (' + readyCount + ' Ready to Revert)' : '');

      tbody.innerHTML = items.map(item => {
        const p = item.patch || item;
        const canRevert = !!item.can_revert;
        const upstreamState = item.upstream_state;
        let issueLink = '<span style="color: var(--muted);">-</span>';
        if (p.upstream_issue_url) {
          const u = p.upstream_issue_url;
          if (u.startsWith('https://') || u.startsWith('http://')) {
            issueLink = '<a href="' + escapeHTML(u) + '" target="_blank" style="color: var(--accent);">' + escapeHTML(u) + '</a>';
          } else {
            issueLink = '<span>' + escapeHTML(u) + '</span>';
          }
        }
        let stateBadge = '';
        if (canRevert) {
          stateBadge = ' <span class="badge badge-revert">Ready to Revert</span>';
        } else if (upstreamState && upstreamState !== 'no_url') {
          stateBadge = ' <span class="badge">[' + escapeHTML(upstreamState) + ']</span>';
        }

        return '<tr style="border-bottom: 1px solid rgba(255,255,255,0.05);">' +
          '<td style="padding: 8px;"><strong>' + escapeHTML(p.dependency) + '</strong></td>' +
          '<td style="padding: 8px;"><span class="badge">' + escapeHTML(p.ecosystem || 'custom') + '</span></td>' +
          '<td style="padding: 8px;"><code>' + escapeHTML(p.patch_target) + '</code></td>' +
          '<td style="padding: 8px;">' + issueLink + stateBadge + '</td>' +
          '<td style="padding: 8px; color: var(--muted);">' + escapeHTML(p.reason || '') + '</td>' +
          '<td style="padding: 8px; text-align: right;">' +
            '<button class="btn btn-discard" style="padding: 3px 8px; font-size: 0.75rem;" onclick="removePatch(\'' + escapeHTML(p.id) + '\')">Remove</button>' +
          '</td>' +
        '</tr>';
      }).join('');
    }

    function openAddPatchModal() {
      const errEl = document.getElementById('add-patch-error');
      if (errEl) errEl.style.display = 'none';
      document.getElementById('patch-dep').value = '';
      document.getElementById('patch-target').value = '';
      document.getElementById('patch-eco').value = '';
      document.getElementById('patch-manifest').value = '';
      document.getElementById('patch-upstream').value = '';
      document.getElementById('patch-reason').value = '';
      document.getElementById('add-patch-modal').style.display = 'flex';
    }

    function closeAddPatchModal(e) {
      if (e && e.target !== document.getElementById('add-patch-modal')) return;
      document.getElementById('add-patch-modal').style.display = 'none';
    }

    async function submitAddPatch() {
      const dep = document.getElementById('patch-dep').value.trim();
      const target = document.getElementById('patch-target').value.trim();
      const eco = document.getElementById('patch-eco').value.trim();
      const manifest = document.getElementById('patch-manifest').value.trim();
      const upstream = document.getElementById('patch-upstream').value.trim();
      const reason = document.getElementById('patch-reason').value.trim();

      if (!dep || !target || !reason) {
        alert('Dependency, Patch Target, and Reason are required.');
        return;
      }

      try {
        const res = await fetch('/api/v1/patches', {
          method: 'POST',
          headers: { ...getHeaders(), 'Content-Type': 'application/json' },
          body: JSON.stringify({
            dependency: dep,
            patch_target: target,
            ecosystem: eco,
            manifest_file: manifest,
            upstream_issue_url: upstream,
            reason: reason
          })
        });
        if (!res.ok) {
          const err = await res.text();
          alert('Failed to record patch: ' + err);
          return;
        }
        closeAddPatchModal();
        await fetchPatches();
        await fetchAudit();
      } catch (err) {
        alert('Network error: ' + err.message);
      }
    }

    async function removePatch(id) {
      if (!confirm('Remove tracked dependency patch from ledger?')) return;
      try {
        const res = await fetch('/api/v1/patches/' + encodeURIComponent(id), {
          method: 'DELETE',
          headers: getHeaders()
        });
        if (!res.ok) {
          const err = await res.text();
          alert('Failed to remove patch: ' + err);
          return;
        }
        await fetchPatches();
        await fetchAudit();
      } catch (err) {
        alert('Network error: ' + err.message);
      }
    }

    async function fetchParked() {
      try {
        const res = await fetch('/api/v1/parked', { headers: getHeaders() });
        if (res.ok) {
          currentParked = await res.json();
          renderParked();
        }
      } catch (err) {
        console.error('fetch parked error', err);
      }
    }

    function renderParked() {
      const container = document.getElementById('parked-container');
      const tbody = document.getElementById('parked-tbody');
      const badge = document.getElementById('parked-badge');
      if (!container || !tbody) return;

      if (!currentParked || currentParked.length === 0) {
        container.style.display = 'none';
        return;
      }

      container.style.display = 'block';
      if (badge) badge.textContent = currentParked.length + ' Parked';

      tbody.innerHTML = currentParked.map(p => {
        return '<tr style="border-bottom: 1px solid rgba(255,255,255,0.05);">' +
          '<td style="padding: 8px;"><code>' + escapeHTML(p.id) + '</code></td>' +
          '<td style="padding: 8px;"><strong>' + escapeHTML(p.dependency) + '</strong></td>' +
          '<td style="padding: 8px;">' + escapeHTML(p.title) + '</td>' +
          '<td style="padding: 8px; color: var(--muted);">' + escapeHTML(p.workspace_file || '-') + '</td>' +
          '<td style="padding: 8px; color: var(--muted);">' + escapeHTML(p.related_dependency || '-') + '</td>' +
          '<td style="padding: 8px; text-align: right;">' +
            '<button class="btn btn-approve" style="padding: 3px 8px; font-size: 0.75rem;" onclick="stageParkedDraft(\'' + escapeHTML(p.id) + '\')">Stage Draft</button>' +
            '<button class="btn btn-discard" style="padding: 3px 8px; font-size: 0.75rem;" onclick="dismissParkedBug(\'' + escapeHTML(p.id) + '\')">Dismiss</button>' +
          '</td>' +
        '</tr>';
      }).join('');
    }

    function stageParkedDraft(id) {
      const b = currentParked.find(x => x.id === id);
      if (!b) return;
      openComposerModal();
      document.getElementById('comp-parked-id').value = b.id || '';
      document.getElementById('comp-related-dep').value = b.related_dependency || '';
      document.getElementById('comp-query').value = b.dependency || '';
      document.getElementById('comp-title').value = b.title || '';
      if (b.workaround_note) {
        document.getElementById('comp-summary').value = 'Discovered anomaly in ' + b.dependency + ': ' + b.title + '\n\nWorkaround/Notes: ' + b.workaround_note;
      } else {
        document.getElementById('comp-summary').value = 'Discovered anomaly in ' + b.dependency + ': ' + b.title;
      }
      if (b.workspace_file) {
        document.getElementById('comp-steps').value = 'Observed in ' + b.workspace_file;
      } else {
        document.getElementById('comp-steps').value = '';
      }
      document.getElementById('comp-logs').value = b.error_snippet || '';
    }

    async function dismissParkedBug(id) {
      if (!confirm('Dismiss parked bug breadcrumb ' + id + '?')) return;
      try {
        const res = await fetch('/api/v1/parked/' + encodeURIComponent(id), {
          method: 'DELETE',
          headers: getHeaders()
        });
        if (!res.ok) {
          const errText = await res.text();
          alert('Dismiss failed: ' + errText);
          return;
        }
        await fetchParked();
        await fetchAudit();
      } catch (err) {
        alert('Network error: ' + err.message);
      }
    }

    async function fetchServices() {
      try {
        const res = await fetch('/api/v1/services', { headers: getHeaders() });
        currentServices = await res.json();
        renderServices();
      } catch (err) {
        const grid = document.getElementById('services-grid');
        if (grid) {
          grid.innerHTML = '<div style="color:var(--danger);">Failed to load services: ' + escapeHTML(err.message) + '</div>';
        }
      }
    }

    function renderServices() {
      const grid = document.getElementById('services-grid');
      if (!grid) return;
      let html = '';

      for (const p of PRESETS) {
        const connected = currentServices.find(s => s.name.toLowerCase() === p.name.toLowerCase());
        const isConn = !!connected;
        const badge = isConn ? '<span class="status-tag status-submitted" style="font-size:0.7rem;">Connected</span>' : '<span class="badge" style="font-size:0.7rem;">+ Connect</span>';
        html += '<div class="service-tile ' + (isConn ? 'connected' : '') + '" onclick="clickPresetTile(\'' + p.name + '\')">' +
          '<div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px;">' +
            '<span style="font-weight:600; color:var(--heading);">' + escapeHTML(p.title) + '</span>' +
            badge +
          '</div>' +
          '<div style="font-size:0.75rem; color:var(--muted); word-break:break-all;">' + escapeHTML(p.protocol) + ' &bull; ' + escapeHTML(p.name) + '</div>' +
        '</div>';
      }

      for (const s of currentServices) {
        if (!PRESETS.some(p => p.name.toLowerCase() === s.name.toLowerCase())) {
          const proto = (s.tracker && s.tracker.protocol) || 'custom';
          html += '<div class="service-tile connected" onclick="openServiceDetailModal(\'' + escapeHTML(s.name) + '\')">' +
            '<div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px;">' +
              '<span style="font-weight:600; color:var(--heading);">' + escapeHTML(s.name) + '</span>' +
              '<span class="status-tag status-submitted" style="font-size:0.7rem;">Connected</span>' +
            '</div>' +
            '<div style="font-size:0.75rem; color:var(--muted); word-break:break-all;">' + escapeHTML(proto) + ' &bull; Custom Service</div>' +
          '</div>';
        }
      }

      grid.innerHTML = html;
    }

    async function clickPresetTile(name) {
      const existing = currentServices.find(s => s.name.toLowerCase() === name.toLowerCase());
      if (existing) {
        openServiceDetailModal(existing.name);
        return;
      }
      const p = PRESETS.find(x => x.name.toLowerCase() === name.toLowerCase());
      if (!p) return;
      try {
        const res = await fetch('/api/v1/services', {
          method: 'POST',
          headers: { ...getHeaders(), 'Content-Type': 'application/json' },
          body: JSON.stringify({
            name: p.name,
            repository_url: p.repo,
            tracker: { protocol: p.protocol, url: p.tracker }
          })
        });
        if (!res.ok) {
          const errText = await res.text();
          alert('Failed to connect ' + p.title + ': ' + errText);
          return;
        }
        await fetchServices();
        await fetchAudit();
      } catch (err) {
        alert('Network error: ' + err.message);
      }
    }

    function openServiceDetailModal(name) {
      const s = currentServices.find(x => x.name.toLowerCase() === name.toLowerCase());
      if (!s) return;
      document.getElementById('service-detail-title').textContent = 'Service: ' + s.name;
      const proto = (s.tracker && s.tracker.protocol) || 'none';
      const trackerURL = (s.tracker && (s.tracker.url || s.tracker.email)) || s.repository_url || '-';
      const parkSnippet = 'bugrouter park ' + s.name + ' "Anomaly description here"';

      let html = '<div style="display:flex; flex-direction:column; gap:12px;">' +
        '<div><label style="color:var(--muted); font-size:0.8rem;">Protocol</label><br><span class="badge">' + escapeHTML(proto) + '</span></div>' +
        '<div><label style="color:var(--muted); font-size:0.8rem;">Repository URL</label><br><code>' + escapeHTML(s.repository_url || '-') + '</code></div>' +
        '<div><label style="color:var(--muted); font-size:0.8rem;">Tracker URL</label><br><code>' + escapeHTML(trackerURL) + '</code></div>' +
        '<div><label style="color:var(--muted); font-size:0.8rem;">1-Click Copyable CLI Park Snippet</label><pre style="cursor:pointer;" title="Click to copy" onclick="copyToClipboard(\'' + escapeHTML(parkSnippet) + '\')">' + escapeHTML(parkSnippet) + '</pre></div>' +
        '<div style="text-align:right; margin-top:8px;">' +
          '<button class="btn btn-discard" onclick="disconnectService(\'' + escapeHTML(s.name) + '\')">Disconnect Service</button>' +
        '</div>' +
      '</div>';

      document.getElementById('service-detail-content').innerHTML = html;
      document.getElementById('service-detail-modal').style.display = 'flex';
    }

    function closeServiceDetailModal(e) {
      if (e && e.target !== document.getElementById('service-detail-modal')) return;
      document.getElementById('service-detail-modal').style.display = 'none';
    }

    async function disconnectService(name) {
      if (!confirm('Disconnect ' + name + ' from org services?')) return;
      try {
        const res = await fetch('/api/v1/services/' + encodeURIComponent(name), {
          method: 'DELETE',
          headers: getHeaders()
        });
        if (!res.ok) {
          const errText = await res.text();
          alert('Disconnect failed: ' + errText);
          return;
        }
        closeServiceDetailModal();
        await fetchServices();
        await fetchAudit();
      } catch (err) {
        alert('Network error: ' + err.message);
      }
    }

    function openAddServiceModal() {
      const errEl = document.getElementById('add-service-error');
      if (errEl) errEl.style.display = 'none';
      document.getElementById('svc-name').value = '';
      document.getElementById('svc-repo').value = '';
      document.getElementById('svc-tracker').value = '';
      document.getElementById('svc-protocol').value = '';
      document.getElementById('add-service-modal').style.display = 'flex';
    }

    function closeAddServiceModal(e) {
      if (e && e.target !== document.getElementById('add-service-modal')) return;
      document.getElementById('add-service-modal').style.display = 'none';
    }

    async function submitCustomService() {
      const name = document.getElementById('svc-name').value.trim();
      const repo = document.getElementById('svc-repo').value.trim();
      const tracker = document.getElementById('svc-tracker').value.trim();
      const protocol = document.getElementById('svc-protocol').value.trim();

      const errEl = document.getElementById('add-service-error');
      if (!name) {
        errEl.textContent = 'Service name is required.';
        errEl.style.display = 'block';
        return;
      }

      const btn = document.getElementById('btn-add-service');
      btn.disabled = true;
      btn.textContent = 'Connecting...';
      errEl.style.display = 'none';

      try {
        const res = await fetch('/api/v1/services', {
          method: 'POST',
          headers: { ...getHeaders(), 'Content-Type': 'application/json' },
          body: JSON.stringify({
            name: name,
            repository_url: repo,
            tracker: { protocol: protocol, url: tracker }
          })
        });

        if (!res.ok) {
          const errText = await res.text();
          errEl.textContent = 'Failed to connect service: ' + errText;
          errEl.style.display = 'block';
          return;
        }

        closeAddServiceModal();
        await fetchServices();
        await fetchAudit();
      } catch (err) {
        errEl.textContent = 'Network error: ' + err.message;
        errEl.style.display = 'block';
      } finally {
        btn.disabled = false;
        btn.textContent = 'Connect Service';
      }
    }

    function copyToClipboard(text) {
      navigator.clipboard.writeText(text).then(() => {
        alert('Copied to clipboard: ' + text);
      }).catch(() => {});
    }

    async function fetchDrafts() {
      try {
        const res = await fetch('/api/v1/drafts', { headers: getHeaders() });
        currentDrafts = await res.json();
        renderTable();
      } catch (err) {
        document.getElementById('drafts-table').innerHTML =
          '<tr><td colspan="7" style="color:var(--danger); text-align:center;">Failed to load drafts: ' + err.message + '</td></tr>';
      }
    }

    function renderTable() {
      const tbody = document.getElementById('drafts-table');
      if (!currentDrafts || currentDrafts.length === 0) {
        tbody.innerHTML = '<tr><td colspan="7" style="text-align:center; color: var(--muted);">No staged drafts pending review.</td></tr>';
        return;
      }
      tbody.innerHTML = currentDrafts.map(d => {
        const isCompanion = d.status === 'companion_only';
        const statusClass = d.status === 'submitted' ? 'status-submitted' : (d.status === 'discarded' ? 'status-discarded' : (isCompanion ? 'status-companion' : 'status-pending'));
        const targetName = (d.target && d.target.canonical_name) || 'unknown';
        const protocol = (d.target && d.target.tracker && d.target.tracker.protocol) || 'none';
        const approveBtn = (!isCompanion && d.status !== 'submitted' && d.status !== 'discarded') ? '<button class="btn btn-approve" onclick="approveDraft(\'' + d.id + '\')">Approve</button>' : '';
        let manualLink = '';
        if (isCompanion && d.submission_url) {
          const u = d.submission_url;
          if (u.startsWith('https://') || u.startsWith('http://') || u.startsWith('mailto:')) {
            manualLink = '<a href="' + escapeHTML(u) + '" target="_blank" class="btn btn-approve" style="text-decoration:none; display:inline-block;">Open Form</a>';
          }
        }
        const discardBtn = (d.status !== 'discarded' && d.status !== 'submitted') ? '<button class="btn btn-discard" onclick="discardDraft(\'' + d.id + '\')">Discard</button>' : '';
        return '<tr>' +
          '<td><code>' + d.id + '</code></td>' +
          '<td>' + escapeHTML(d.title || '') + '</td>' +
          '<td>' + escapeHTML(targetName) + '</td>' +
          '<td><span class="badge">' + protocol + '</span></td>' +
          '<td><span class="status-tag ' + statusClass + '">' + d.status + '</span></td>' +
          '<td>' + new Date(d.created_at).toLocaleString() + '</td>' +
          '<td>' +
            '<button class="btn btn-inspect" onclick="inspectDraft(\'' + d.id + '\')">Inspect</button>' +
            approveBtn +
            manualLink +
            discardBtn +
          '</td>' +
        '</tr>';
      }).join('');
    }

    function inspectDraft(id) {
      const d = currentDrafts.find(x => x.id === id);
      if (!d) return;
      document.getElementById('modal-title').textContent = 'Draft: ' + d.title;
      let bodyHtml = '';

      if (d.status === 'companion_only' || (d.template && d.template.policy && d.template.policy.ai_opt_out)) {
        const policy = (d.template && d.template.policy) || {};
        const reason = policy.opt_out_reason || 'Upstream maintainer restricts automated or AI-assisted issue filing';
        bodyHtml += '<div style="margin-bottom:16px; padding:12px; background:rgba(88,166,255,0.1); border:1px solid var(--accent); border-radius:6px;">' +
          '<h4 style="margin:0 0 6px 0; color:var(--accent);">Maintainer Empathy &bull; Companion Mode</h4>' +
          '<p style="margin:0 0 8px 0; font-size:0.85rem;">' + escapeHTML(reason) + '</p>';
        if (policy.checklist_rules && policy.checklist_rules.length > 0) {
          bodyHtml += '<p style="margin:4px 0 2px 0; font-weight:600; font-size:0.8rem;">Maintainer Checklist Rules:</p><ul style="margin:0; padding-left:20px; font-size:0.8rem;">';
          for (const rule of policy.checklist_rules) {
            bodyHtml += '<li>' + escapeHTML(rule) + '</li>';
          }
          bodyHtml += '</ul>';
        }
        if (d.submission_url) {
          const u = d.submission_url;
          if (u.startsWith('https://') || u.startsWith('http://') || u.startsWith('mailto:')) {
            bodyHtml += '<div style="margin-top:10px;"><a href="' + escapeHTML(u) + '" target="_blank" class="btn btn-approve" style="text-decoration:none; display:inline-block;">Open Submission Form (Manual Filing)</a></div>';
          }
        }
        bodyHtml += '</div>';
      }

      bodyHtml += '<h4>Target Metadata</h4><p>Target: <b>' + (d.target.canonical_name || '') + '</b> | Protocol: <b>' + (d.target.tracker.protocol || '') + '</b></p>';
      if (d.submission_url) {
        const u = d.submission_url;
        if (u.startsWith('https://') || u.startsWith('http://') || u.startsWith('mailto:')) {
          bodyHtml += '<p>Submission URL: <a href="' + escapeHTML(u) + '" target="_blank" style="color:var(--accent);">' + escapeHTML(u) + '</a></p>';
        } else {
          bodyHtml += '<p>Submission URL: <span>' + escapeHTML(u) + '</span></p>';
        }
      }
      if (d.template) {
        bodyHtml += '<h4>Template Schema</h4><p>Name: ' + escapeHTML(d.template.name || '') + ' (' + d.template.format + ')</p>';
      }
      if (d.potential_duplicates && d.potential_duplicates.length > 0) {
        bodyHtml += '<div style="margin-top:12px; padding:12px; background:rgba(210,153,34,0.15); border:1px solid var(--warning); border-radius:6px;">';
        bodyHtml += '<h4 style="margin:0 0 8px 0; color:var(--warning);">Potential Upstream Duplicates</h4><ul style="margin:0; padding-left:20px;">';
        for (const dup of d.potential_duplicates) {
          const scorePct = (dup.score * 100).toFixed(0) + '%';
          const link = (dup.url && (dup.url.startsWith('https://') || dup.url.startsWith('http://'))) ?
            '<a href="' + escapeHTML(dup.url) + '" target="_blank" style="color:var(--accent);">' + escapeHTML(dup.title || dup.id) + '</a>' :
            escapeHTML(dup.title || dup.id);
          bodyHtml += '<li>[' + escapeHTML(dup.state || 'unknown') + '] ' + link + ' <span class="badge">' + scorePct + ' match</span></li>';
        }
        bodyHtml += '</ul></div>';
      }
      if (d.related_issues && d.related_issues.length > 0) {
        const relDep = d.related_dependency ? ' (' + escapeHTML(d.related_dependency) + ')' : '';
        bodyHtml += '<div style="margin-top:12px; padding:12px; background:rgba(88,166,255,0.08); border:1px solid rgba(88,166,255,0.3); border-radius:6px;">';
        bodyHtml += '<h4 style="margin:0 0 8px 0; color:var(--accent);">Correlated Evidence' + relDep + '</h4><ul style="margin:0; padding-left:20px;">';
        for (const rel of d.related_issues) {
          const link = (rel.url && (rel.url.startsWith('https://') || rel.url.startsWith('http://'))) ?
            '<a href="' + escapeHTML(rel.url) + '" target="_blank" style="color:var(--accent);">' + escapeHTML(rel.title || rel.id) + '</a>' :
            escapeHTML(rel.title || rel.id);
          bodyHtml += '<li>[#' + escapeHTML(rel.id) + '] ' + link + ' (' + escapeHTML(rel.state || 'unknown') + ')</li>';
        }
        bodyHtml += '</ul></div>';
      }
      bodyHtml += '<h4>Scrubbed Markdown Body</h4><pre>' + escapeHTML(d.markdown_body || '') + '</pre>';
      document.getElementById('modal-content').innerHTML = bodyHtml;
      document.getElementById('modal').style.display = 'flex';
    }

    function closeModal() {
      document.getElementById('modal').style.display = 'none';
    }

    function openComposerModal() {
      const errEl = document.getElementById('composer-error');
      if (errEl) errEl.style.display = 'none';
      const pidEl = document.getElementById('comp-parked-id');
      if (pidEl) pidEl.value = '';
      const rdepEl = document.getElementById('comp-related-dep');
      if (rdepEl) rdepEl.value = '';
      document.getElementById('composer-modal').style.display = 'flex';
    }

    function closeComposerModal(e) {
      if (e && e.target !== document.getElementById('composer-modal')) return;
      document.getElementById('composer-modal').style.display = 'none';
    }

    async function submitGuidedDraft() {
      const query = document.getElementById('comp-query').value.trim();
      const title = document.getElementById('comp-title').value.trim();
      const summary = document.getElementById('comp-summary').value.trim();
      const steps = document.getElementById('comp-steps').value.trim();
      const expected = document.getElementById('comp-expected').value.trim();
      const actual = document.getElementById('comp-actual').value.trim();
      const logs = document.getElementById('comp-logs').value.trim();
      const includeTelemetry = document.getElementById('comp-telemetry').checked;
      const strictQuality = document.getElementById('comp-strict').checked;
      const parkedId = (document.getElementById('comp-parked-id')?.value || '').trim();
      const relatedDep = (document.getElementById('comp-related-dep')?.value || '').trim();

      const errEl = document.getElementById('composer-error');
      if (!query || !title) {
        errEl.textContent = 'Target query and title are required.';
        errEl.style.display = 'block';
        return;
      }

      const btn = document.getElementById('btn-submit-draft');
      btn.disabled = true;
      btn.textContent = 'Staging...';
      errEl.style.display = 'none';

      try {
        const payload = {
          query: query,
          title: title,
          summary: summary,
          steps_to_reproduce: steps,
          expected_behavior: expected,
          actual_behavior: actual,
          logs: logs,
          include_telemetry: includeTelemetry,
          strict_quality: strictQuality
        };
        if (parkedId) payload.parked_id = parkedId;
        if (relatedDep) payload.related_dependency = relatedDep;

        const res = await fetch('/api/v1/drafts', {
          method: 'POST',
          headers: {
            ...getHeaders(),
            'Content-Type': 'application/json'
          },
          body: JSON.stringify(payload)
        });

        if (!res.ok) {
          if (res.status === 422) {
            const quality = await res.json();
            let msg = 'Strict quality check failed (Score: ' + quality.score + '/100, Grade: ' + quality.grade + '):';
            if (quality.issues && quality.issues.length > 0) {
              msg += '\n- ' + quality.issues.join('\n- ');
            }
            alert(msg);
          } else {
            const errText = await res.text();
            alert('Failed to stage draft: ' + errText);
          }
          return;
        }

        const createdDraft = await res.json();
        closeComposerModal();
        await fetchParked();
        await fetchDrafts();
        await fetchAudit();
        inspectDraft(createdDraft.id);
      } catch (err) {
        alert('Network error: ' + err.message);
      } finally {
        btn.disabled = false;
        btn.textContent = 'Stage Draft';
      }
    }

    function refreshQueue() {
      fetchPatches();
      fetchParked();
      fetchServices();
      fetchDrafts();
      fetchAudit();
    }

    async function fetchAudit() {
      try {
        const res = await fetch('/api/v1/audit', { headers: getHeaders() });
        const events = await res.json();
        renderAudit(events);
      } catch (err) {
        document.getElementById('audit-table').innerHTML =
          '<tr><td colspan="6" style="color:var(--danger); text-align:center;">Failed to load audit log: ' + err.message + '</td></tr>';
      }
    }

    function renderAudit(events) {
      const tbody = document.getElementById('audit-table');
      if (!events || events.length === 0) {
        tbody.innerHTML = '<tr><td colspan="6" style="text-align:center; color: var(--muted);">No recent audit events recorded.</td></tr>';
        return;
      }
      tbody.innerHTML = events.map(e => {
        let details = '-';
        if (e.issue_url) {
          const u = e.issue_url;
          if (u.startsWith('https://') || u.startsWith('http://')) {
            details = '<a href="' + escapeHTML(u) + '" target="_blank" style="color:var(--accent);">' + escapeHTML(u) + '</a>';
          } else {
            details = escapeHTML(u);
          }
        } else if (e.error) {
          details = '<span style="color:var(--danger);">' + escapeHTML(e.error) + '</span>';
        }
        return '<tr>' +
          '<td>' + new Date(e.timestamp).toLocaleString() + '</td>' +
          '<td><span class="badge">' + escapeHTML(e.action || '') + '</span></td>' +
          '<td><code>' + escapeHTML(e.draft_id || '') + '</code></td>' +
          '<td>' + escapeHTML(e.target || '') + '</td>' +
          '<td>' + escapeHTML(e.protocol || '') + '</td>' +
          '<td>' + details + '</td>' +
        '</tr>';
      }).join('');
    }

    async function approveDraft(id) {
      if (!confirm('Approve and submit draft ' + id + ' to upstream tracker?')) return;
      try {
        const res = await fetch('/api/v1/drafts/' + id + '/approve', {
          method: 'POST',
          headers: getHeaders()
        });
        if (!res.ok) {
          const errText = await res.text();
          alert('Approval failed: ' + errText);
        } else {
          await fetchDrafts();
          await fetchAudit();
        }
      } catch (err) {
        alert('Network error: ' + err.message);
      }
    }

    async function discardDraft(id) {
      if (!confirm('Discard staged draft ' + id + '?')) return;
      try {
        const res = await fetch('/api/v1/drafts/' + id + '/discard', {
          method: 'POST',
          headers: getHeaders()
        });
        if (!res.ok) {
          const errText = await res.text();
          alert('Discard failed: ' + errText);
        } else {
          await fetchDrafts();
          await fetchAudit();
        }
      } catch (err) {
        alert('Network error: ' + err.message);
      }
    }

    function escapeHTML(str) {
      return str.replace(/[&<>'"]/g, tag => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', "'": '&#39;', '"': '&quot;'
      }[tag] || tag));
    }

    async function fetchStack(checkUpstream = false) {
      const tbody = document.getElementById('stack-table');
      if (checkUpstream) {
        tbody.innerHTML = '<tr><td colspan="7" style="text-align:center; color: var(--muted);">Scanning upstream trackers for open bugs...</td></tr>';
      }
      try {
        const url = '/api/v1/stack' + (checkUpstream ? '?check_upstream=1' : '');
        const res = await fetch(url, { headers: getHeaders() });
        const report = await res.json();
        renderStack(report);
      } catch (err) {
        tbody.innerHTML = '<tr><td colspan="7" style="color:var(--danger); text-align:center;">Failed to load stack radar: ' + err.message + '</td></tr>';
      }
    }

    function renderStack(report) {
      const tbody = document.getElementById('stack-table');
      if (!report || !report.entries || report.entries.length === 0) {
        tbody.innerHTML = '<tr><td colspan="7" style="text-align:center; color: var(--muted);">No workspace dependencies discovered.</td></tr>';
        return;
      }
      tbody.innerHTML = report.entries.map(e => {
        const d = e.dependency;
        const target = d.target;
        const protocol = (target && target.tracker && target.tracker.protocol) || (d.resolution_error ? 'error' : 'unresolved');
        const trackerURL = (target && target.tracker && (target.tracker.url || target.tracker.email)) || (d.resolution_error || '-');
        let trackerLink = escapeHTML(trackerURL);
        if (trackerURL.startsWith('http://') || trackerURL.startsWith('https://')) {
          trackerLink = '<a href="' + escapeHTML(trackerURL) + '" target="_blank" style="color:var(--accent);">' + escapeHTML(trackerURL) + '</a>';
        }

        let bugsHtml = '<span style="color:var(--muted);">No issues flagged</span>';
        if (e.upstream_bugs && e.upstream_bugs.length > 0) {
          bugsHtml = '<ul style="margin:0; padding-left:16px;">' + e.upstream_bugs.map(b => {
            const bLink = (b.url && (b.url.startsWith('http://') || b.url.startsWith('https://'))) ?
              '<a href="' + escapeHTML(b.url) + '" target="_blank" style="color:var(--warning);">' + escapeHTML(b.title || b.id) + '</a>' :
              escapeHTML(b.title || b.id);
            return '<li>[#' + escapeHTML(b.id) + '] ' + bLink + '</li>';
          }).join('') + '</ul>';
        }

        return '<tr>' +
          '<td><b>' + escapeHTML(d.name || '') + '</b></td>' +
          '<td><code>' + escapeHTML(d.version || 'latest') + '</code></td>' +
          '<td><span class="badge">' + escapeHTML(d.ecosystem || '') + '</span></td>' +
          '<td>' + escapeHTML(d.manifest || '') + '</td>' +
          '<td><span class="badge">' + escapeHTML(protocol) + '</span></td>' +
          '<td>' + trackerLink + '</td>' +
          '<td>' + bugsHtml + '</td>' +
        '</tr>';
      }).join('');
    }

    fetchPatches();
    fetchParked();
    fetchServices();
    fetchDrafts();
    fetchAudit();
