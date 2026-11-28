'use strict';

const $app = document.getElementById('app');
const $who = document.getElementById('who');
let me = null;

const h = (tag, attrs, ...kids) => {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'class') el.className = v;
    else if (v !== false && v != null) el.setAttribute(k, v);
  }
  for (const c of kids.flat()) {
    if (c != null) el.append(c.nodeType ? c : document.createTextNode(String(c)));
  }
  return el;
};

function shieldSvg() {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('width', '24');
  svg.setAttribute('height', '24');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2.2');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  const p1 = document.createElementNS(ns, 'path');
  p1.setAttribute('d', 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z');
  const p2 = document.createElementNS(ns, 'path');
  p2.setAttribute('d', 'M9 12l2 2 4-4');
  svg.append(p1, p2);
  return svg;
}

function safeUrl(raw) {
  try {
    const parsed = new URL(String(raw || '').trim());
    return parsed.protocol === 'https:' || parsed.protocol === 'http:' ? parsed.href : '';
  } catch {
    return '';
  }
}

async function api(path, method = 'GET', body) {
  const r = await fetch('/api' + path, {
    method,
    credentials: 'same-origin',
    headers: { 'content-type': 'application/json', 'x-secumesh': '1' },
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw Object.assign(new Error(data.error || 'Request failed'), { status: r.status });
  return data;
}

const fmt = (ms) => new Date(ms).toLocaleString();

function authView(mode = 'login') {
  const err = h('div', { class: 'err', hidden: true, role: 'alert' });
  const email = h('input', { type: 'email', id: 'email', placeholder: 'analyst@domain.com', autocomplete: 'email', required: true });
  const pw = h('input', {
    type: 'password',
    id: 'pw',
    placeholder: mode === 'login' ? 'Enter your password' : 'Minimum 10 characters',
    autocomplete: mode === 'login' ? 'current-password' : 'new-password',
    required: true,
  });
  const btn = h('button', { type: 'submit', class: 'btn-block' }, mode === 'login' ? 'Sign In to Console' : 'Create Security Account');

  const form = h('form', {
    onsubmit: async (e) => {
      e.preventDefault();
      btn.disabled = true;
      err.hidden = true;
      try {
        me = await api(mode === 'login' ? '/login' : '/register', 'POST', {
          email: email.value.trim(),
          password: pw.value,
        });
        main();
      } catch (x) {
        err.textContent = x.message;
        err.hidden = false;
        btn.disabled = false;
      }
    },
  },
    h('label', { for: 'email' }, 'Email Address'),
    h('div', { class: 'input-wrap' }, email),
    h('label', { for: 'pw' }, mode === 'login' ? 'Password' : 'Password (10+ characters)'),
    h('div', { class: 'input-wrap' }, pw),
    h('div', { style: 'margin-top:22px' }, btn),
    err
  );

  $app.replaceChildren(
    h('div', { class: 'auth-container' },
      h('div', { class: 'card' },
        h('div', { class: 'auth-header' },
          h('div', { class: 'auth-logo', 'aria-hidden': 'true' }, shieldSvg()),
          h('h1', {}, mode === 'login' ? 'SecuMesh Console' : 'Create Account'),
          h('p', { class: 'sub' }, 'Automated OWASP Top 10:2025 web security diagnostics.')
        ),
        form,
        h('div', { class: 'auth-switch' },
          mode === 'login' ? 'Need an account? ' : 'Already have an account? ',
          h('button', {
            class: 'row-link',
            type: 'button',
            onclick: () => authView(mode === 'login' ? 'register' : 'login'),
          }, mode === 'login' ? 'Register now' : 'Sign in'))
      )
    )
  );
}

function resultView(r) {
  const score = Number(r.score) || 0;
  const color = score >= 80 ? 'var(--pass)' : score >= 50 ? 'var(--warn)' : 'var(--fail)';
  const label = { pass: 'Pass', warn: 'Issues', fail: 'Fail', manual: 'Manual' };
  const sevText = { high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };
  const categories = Array.isArray(r.categories) ? r.categories : [];
  const findings = Array.isArray(r.findings) ? r.findings : [];

  return h('div', { class: 'card' },
    h('div', { class: 'report-header' },
      h('div', { class: 'score-cluster' },
        h('div', { class: 'score-ring', style: 'color:' + color },
          h('span', { class: 'n' }, String(score)),
          h('span', { class: 'of' }, '/ 100')
        ),
        h('div', {},
          h('h2', {}, 'Security Assessment Report'),
          h('div', { class: 'target-url' }, String(r.target || ''))
        )
      ),
      h('div', { class: 'report-badges' },
        r.httpStatus ? h('span', { class: 'stat-chip' }, 'HTTP ' + String(r.httpStatus)) : null,
        h('span', { class: 'stat-chip' }, ((Number(r.durationMs) || 0) / 1000).toFixed(1) + 's scan'),
        h('span', { class: 'stat-chip' }, findings.length + ' findings')
      )
    ),
    h('div', { class: 'mesh', role: 'list' },
      categories.map((c) => {
        const st = ['pass', 'warn', 'fail', 'manual'].includes(c.status) ? c.status : 'manual';
        return h('div', { class: 'tile ' + st, role: 'listitem', title: c.name },
          h('div', { class: 'tile-top' },
            h('b', {}, c.id),
            h('span', { class: 'tile-pill' }, (label[st] || st) + (c.count ? ' · ' + c.count : ''))
          ),
          h('span', { class: 'tile-name' }, c.name)
        );
      })
    ),
    h('div', { class: 'note-line' }, 'Note: A09 (Security Logging and Alerting) cannot be verified externally and requires internal review.'),
    findings.length
      ? h('div', { class: 'findings-list' },
          findings.map((f) => {
            const sev = ['high', 'medium', 'low', 'info'].includes(f.sev) ? f.sev : 'info';
            const catName = (categories.find((c) => c.id === f.cat) || {}).name || '';
            return h('div', { class: 'f ' + sev },
              h('div', { class: 'f-head' },
                h('span', { class: 'meta' }, [f.cat, catName].filter(Boolean).join(' · ')),
                h('span', { class: 'sev-tag' }, sevText[sev])
              ),
              h('h3', {}, f.title),
              h('p', {}, f.detail)
            );
          })
        )
      : h('div', { class: 'clean-state' }, 'No vulnerabilities or misconfigurations detected in automated checks.')
  );
}

function main() {
  $who.replaceChildren(
    h('div', { class: 'user-pill' },
      h('span', { class: 'user-dot', 'aria-hidden': 'true' }),
      h('span', {}, me.email)
    ),
    h('span', { class: 'badge ' + (me.role === 'admin' ? 'admin' : 'user') }, me.role === 'admin' ? 'Security Admin' : 'User'),
    h('button', {
      class: 'ghost',
      type: 'button',
      onclick: async () => {
        await api('/logout', 'POST').catch(() => {});
        me = null;
        boot();
      },
    }, 'Sign out')
  );

  const tabs = [
    ['scan', 'New Scan', scanTab],
    ['history', 'My Scans', () => historyTab(false)],
  ];
  if (me.role === 'admin') {
    tabs.push(
      ['all', 'All Scans', () => historyTab(true)],
      ['users', 'Users', usersTab],
      ['audit', 'Audit Log', auditTab]
    );
  }

  const body = h('div');
  const bar = h('div', { class: 'tabs', role: 'tablist' });
  const open = (id) => {
    bar.querySelectorAll('button').forEach((b) => b.setAttribute('aria-selected', String(b.dataset.id === id)));
    tabs.find((t) => t[0] === id)[2](body);
  };
  tabs.forEach(([id, name]) => {
    bar.append(h('button', { type: 'button', role: 'tab', 'data-id': id, onclick: () => open(id) }, name));
  });

  const hero = h('section', { class: 'hero-banner' },
    h('div', {},
      h('div', { class: 'hero-kicker' }, 'Active Security Analysis'),
      h('h1', {}, 'Web Application Vulnerability Scanner'),
      h('p', {}, 'Inspect HTTP headers, TLS posture, cookies, CORS, and exposure surfaces mapped directly to OWASP Top 10:2025.')
    ),
    h('div', { class: 'hero-metrics' },
      h('div', { class: 'metric-box' }, h('span', {}, 'Standard'), h('strong', {}, 'OWASP 2025')),
      h('div', { class: 'metric-box' }, h('span', {}, 'Coverage'), h('strong', {}, '10 Domains'))
    )
  );

  $app.replaceChildren(hero, h('div', { class: 'nav-shell' }, bar), body);
  open('scan');
}

function scanTab(body) {
  const url = h('input', { type: 'url', id: 'url', placeholder: 'https://example.com', required: true });
  const ok = h('input', { type: 'checkbox', id: 'ok' });
  const err = h('div', { class: 'err', hidden: true, role: 'alert' });
  const out = h('div');
  const btn = h('button', { type: 'submit' }, 'Launch Security Scan');

  const form = h('form', {
    onsubmit: async (e) => {
      e.preventDefault();
      err.hidden = true;
      out.replaceChildren();
      const normalized = safeUrl(url.value);
      if (!normalized) {
        err.textContent = 'Please enter a valid http:// or https:// URL.';
        err.hidden = false;
        return;
      }
      btn.disabled = true;
      btn.textContent = 'Scanning target… please wait';
      try {
        const res = await api('/scan', 'POST', { url: normalized, authorized: ok.checked });
        out.replaceChildren(resultView(res));
      } catch (x) {
        err.textContent = x.message;
        err.hidden = false;
      } finally {
        btn.disabled = false;
        btn.textContent = 'Launch Security Scan';
      }
    },
  },
    h('label', { for: 'url' }, 'Target Website URL'),
    url,
    h('label', { class: 'check', for: 'ok' },
      ok,
      h('span', {}, 'I confirm that I own this target or hold explicit written authorization to perform security testing.')
    ),
    btn,
    err
  );

  body.replaceChildren(
    h('div', { class: 'card' },
      h('div', { class: 'card-head' },
        h('div', {},
          h('h2', {}, 'Target Configuration'),
          h('p', { class: 'sub' }, 'Runs non-intrusive passive checks and safe security probes.')
        )
      ),
      form
    ),
    out
  );
}

function table(body, title, subtitle, head, rows) {
  body.replaceChildren(
    h('div', { class: 'card' },
      h('div', { class: 'card-head' },
        h('div', {},
          h('h2', {}, title),
          subtitle ? h('p', { class: 'sub' }, subtitle) : null
        )
      ),
      rows.length
        ? h('div', { class: 'scroll' },
            h('table', {},
              h('thead', {}, h('tr', {}, head.map((x) => h('th', {}, x)))),
              h('tbody', {}, rows)
            )
          )
        : h('p', { class: 'sub' }, 'No records available yet.')
    )
  );
}

function scoreClass(s) {
  const n = Number(s);
  if (Number.isNaN(n)) return '';
  return n >= 80 ? '' : n >= 50 ? ' mid' : ' low';
}

async function historyTab(all) {
  try {
    const list = await api('/scans' + (all ? '?all=1' : ''));
    const detail = h('div');
    const rows = list.map((s) => h('tr', {},
      h('td', {}, h('button', {
        class: 'row-link',
        type: 'button',
        onclick: async () => {
          detail.replaceChildren(h('div', { class: 'card' }, h('p', { class: 'sub' }, 'Loading assessment report…')));
          try {
            detail.replaceChildren(resultView(await api('/scans/' + encodeURIComponent(s.id))));
          } catch (x) {
            detail.replaceChildren(h('div', { class: 'err' }, x.message));
          }
        },
      }, s.target)),
      h('td', {}, h('span', { class: 'score-pill' + scoreClass(s.score) }, String(s.score ?? '-') + ' / 100')),
      all ? h('td', {}, s.email) : null,
      h('td', {}, fmt(s.created))
    ));
    table(
      $app.lastChild,
      all ? 'Organization Scan History' : 'My Scan History',
      'Select any scanned target below to inspect its full OWASP breakdown.',
      ['Target', 'Score', all ? 'Analyst' : null, 'Timestamp'].filter(Boolean),
      rows
    );
    $app.lastChild.append(detail);
  } catch (x) {
    $app.lastChild.replaceChildren(h('div', { class: 'err' }, x.message));
  }
}

async function usersTab(body) {
  try {
    const u = await api('/admin/users');
    table(
      body,
      'Registered Accounts',
      'Active analysts and security administrators with access to SecuMesh.',
      ['Email', 'Role', 'Created'],
      u.map((x) => h('tr', {},
        h('td', {}, x.email),
        h('td', {}, h('span', { class: 'badge ' + (x.role === 'admin' ? 'admin' : 'user') }, x.role)),
        h('td', {}, fmt(x.created))
      ))
    );
  } catch (x) {
    body.replaceChildren(h('div', { class: 'err' }, x.message));
  }
}

async function auditTab(body) {
  try {
    const a = await api('/admin/audit');
    table(
      body,
      'Security Audit Trail',
      'Latest 200 authentication and scanning events recorded by the platform.',
      ['Timestamp', 'User', 'Action', 'Detail'],
      a.map((x) => h('tr', {},
        h('td', {}, fmt(x.created)),
        h('td', {}, x.email || '-'),
        h('td', {}, h('span', { class: 'badge' }, x.action)),
        h('td', {}, x.detail || '')
      ))
    );
  } catch (x) {
    body.replaceChildren(h('div', { class: 'err' }, x.message));
  }
}

async function boot() {
  try {
    me = await api('/me');
    main();
  } catch {
    $who.replaceChildren();
    authView('login');
  }
}

boot();
