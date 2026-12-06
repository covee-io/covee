// Dependency-free interaction tests for sensitive console behavior. This small
// DOM harness deliberately has no HTML parser or browser storage: rendering
// untrusted HTML or persisting credentials makes these tests fail.
const test = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const vm = require('node:vm');

class Element {
  constructor(tag, document) {
    this.tagName = tag.toUpperCase(); this.document = document;
    this.childNodes = []; this.parentNode = null; this.attributes = {};
    this.dataset = {}; this.listeners = {}; this.className = ''; this._text = ''; this._value = '';
    this.hidden = false; this.disabled = false; this.checked = false; this.open = false;
    this.classList = { toggle: (name, active) => { const classes = new Set(this.className.split(' ').filter(Boolean)); if (active) classes.add(name); else classes.delete(name); this.className = [...classes].join(' '); }, add: name => { this.className += ' ' + name; }, remove: name => { this.className = this.className.split(' ').filter(part => part && part !== name).join(' '); } };
  }
  set innerHTML(_) { throw new Error('HTML rendering is forbidden in this harness'); }
  get children() { return this.childNodes; }
  get isConnected() { return this === this.document.root || !!this.parentNode?.isConnected; }
  get textContent() { return this._text + this.childNodes.map(node => node.textContent).join(''); }
  set textContent(value) { this.childNodes.forEach(child => { child.parentNode = null; }); this.childNodes = []; this._text = String(value); }
  get value() { return this._value || (this.tagName === 'SELECT' ? this.childNodes[0]?.value || '' : ''); }
  set value(value) { this._value = String(value); }
  append(...nodes) { for (const node of nodes) { if (node.parentNode) node.parentNode.childNodes = node.parentNode.childNodes.filter(child => child !== node); node.parentNode = this; this.childNodes.push(node); } }
  prepend(node) { this.append(node); this.childNodes = [node, ...this.childNodes.filter(child => child !== node)]; }
  replaceChildren(...nodes) { this.childNodes.forEach(node => { node.parentNode = null; }); this.childNodes = []; this._text = ''; this.append(...nodes); }
  setAttribute(key, value) { this.attributes[key] = String(value); }
  removeAttribute(key) { delete this.attributes[key]; }
  getAttribute(key) { return this.attributes[key]; }
  addEventListener(type, fn, options) { (this.listeners[type] ||= []).push({ fn, once: options?.once }); }
  removeEventListener(type, fn) { this.listeners[type] = (this.listeners[type] || []).filter(listener => listener.fn !== fn); }
  async dispatch(type) {
    for (const listener of [...this.listeners[type] || []]) {
      if (listener.once) this.removeEventListener(type, listener.fn);
      await listener.fn({ type, target: this, preventDefault() {} });
    }
  }
  focus() { this.document.activeElement = this; }
  showModal() { this.open = true; }
  close() { this.open = false; }
  setCustomValidity() {}
  reportValidity() {}
  matches(selector) {
    if (selector.startsWith('#')) return this.id === selector.slice(1);
    if (selector.startsWith('.')) return this.className.split(' ').includes(selector.slice(1));
    return this.tagName === selector.toUpperCase();
  }
  querySelectorAll(selector) {
    const result = [];
    const parts = selector.replaceAll(' > ', ' ').split(' ');
    const final = parts.pop();
    const selectors = final.split(',');
    const visit = node => {
      for (const child of node.childNodes) {
        if (selectors.some(part => child.matches(part))) {
          let ancestor = child.parentNode; let match = true;
          for (const part of [...parts].reverse()) {
            while (ancestor && !ancestor.matches(part)) ancestor = ancestor.parentNode;
            if (!ancestor) { match = false; break; }
            ancestor = ancestor.parentNode;
          }
          if (match) result.push(child);
        }
        visit(child);
      }
    };
    visit(this); return result;
  }
  querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
}

const flush = async () => { for (let i = 0; i < 15; i++) await new Promise(resolve => setImmediate(resolve)); };

// What /api/access answers: the policy's rules as the Access page shows them.
const revisionA = 'a'.repeat(64), revisionB = 'b'.repeat(64);
const accessRule = (src, dst, ip = ['*'], extra = {}) => ({ src, dst, ip, keptBy: '', plain: true, ...extra });
const accessView = (rules, extra = {}) => ({ revision: revisionA, updatedAt: '2026-01-02T03:04:05Z', readable: true, rules, tags: ['tag:server'], other: { acls: 0, ssh: 0 }, ...extra });
const everyone = 'autogroup:member';
const administrator = { body: { authenticated: true, csrfToken: 'csrf-fixture', permissions: { canRead: true, canWrite: true } } };
const reader = { body: { authenticated: true, csrfToken: 'reader-csrf', permissions: { canRead: true, canWrite: false } } };

async function harness(route, respond, authMode = 'token') {
  const authConfig = typeof authMode === 'object' ? authMode : { mode: authMode };
  const selection = { node: null, removeAllRanges() { this.node = null; }, addRange(range) { this.node = range.node; } };
  const document = { activeElement: null, title: '', createElement(tag) { return new Element(tag, this); }, createElementNS(_, tag) { return new Element(tag, this); }, querySelector(selector) { return this.root.querySelector(selector); }, createRange() { return { selectNodeContents(node) { this.node = node; } }; } };
  document.root = new Element('body', document);
  const add = (tag, id, parent = document.root, className = '') => { const node = document.createElement(tag); node.id = id; node.className = className; parent.append(node); return node; };
  add('div', 'boot'); add('span', 'session-identity'); add('p', 'signin-description'); add('p', 'signin-note'); const oidcForm = add('form', 'oidc-login-form'); add('button', '', oidcForm).textContent = 'Sign in with Entra ID'; const signin = add('section', 'signin'); const login = add('form', 'login-form', signin); add('input', 'login-token', login); add('p', 'login-error', login); add('button', '', login).textContent = 'Open console';
  const app = add('div', 'app'); const sidebar = add('aside', '', app, 'sidebar'); add('a', '', sidebar, 'brand'); add('nav', 'navigation', sidebar); add('strong', 'network-name', sidebar); add('button', 'logout', sidebar);
  const topbar = add('div', '', app, 'topbar-right'); add('span', 'sync-status', topbar); add('span', 'breadcrumb-title', app); add('div', 'page', app); add('div', 'notification');
  const dialog = add('dialog', 'dialog'); add('div', 'dialog-content', dialog);
  const location = { pathname: '/', hash: '#' + route, assign(url) { this.navigated = url; } };
  const requests = [];
  const context = { document, Node: Element, location, URL, Intl, Date, Error, TypeError, Number, String, Object, Array, Promise, setTimeout: (fn, ms) => { const timer = setTimeout(fn, ms); timer.unref(); return timer; }, clearTimeout, AbortController, navigator: {}, history: { pushState(_, __, hash) { location.hash = hash; }, replaceState(_, __, hash) { location.hash = hash; } }, window: { addEventListener() {}, getSelection() { return selection; } }, fetch: async (path, options) => { requests.push({ path, ...options }); const result = path === '/auth/config' ? { body: authConfig } : await respond(path, options); return { ok: (result.status || 200) < 400, status: result.status || 200, json: async () => { if (result.invalidJSON) throw new SyntaxError('Truncated response'); return Object.hasOwn(result, 'body') ? result.body : {}; } }; } };
  Object.defineProperty(context, 'localStorage', { get() { throw new Error('Persistent credential storage is forbidden'); } });
  Object.defineProperty(context, 'sessionStorage', { get() { throw new Error('Persistent credential storage is forbidden'); } });
  vm.runInNewContext(readFileSync(__dirname + '/assets/app.js', 'utf8'), context, { filename: 'app.js' });
  await flush();
  const findButton = text => document.root.querySelectorAll('button').find(node => node.textContent === text || node.querySelector('span')?.textContent === text);
  return { document, requests, findButton, flush, selection, location };
}

test('OIDC mode offers organization sign-in and hides the administrator token form', async () => {
  const h = await harness('overview', async path => {
    if (path === '/api/session') return { status: 401 };
    if (path === '/auth/oidc/login') return { body: { authorizationUrl: 'https://login.microsoftonline.com/tenant/oauth2/v2.0/authorize?state=fixture' } };
    throw new Error('Unexpected request ' + path);
  }, 'oidc');
  assert.equal(h.document.querySelector('#login-form').hidden, true);
  assert.equal(h.document.querySelector('#oidc-login-form').hidden, false);
  assert.ok(h.document.querySelector('#signin-description').textContent.includes('organization account'));
  assert.equal(h.requests.filter(r => r.path === '/api/login').length, 0);
  await h.document.querySelector('#oidc-login-form').dispatch('submit'); await h.flush();
  assert.ok(h.location.navigated.startsWith('https://login.microsoftonline.com/'));
  assert.equal(h.requests.find(r => r.path === '/auth/oidc/login').method, 'POST');
});

test('broker sign-in navigates through the shared provider chooser without token login', async () => {
  const h = await harness('overview', async path => {
    if (path === '/api/session') return { status: 401 };
    if (path === '/auth/oidc/login') return { body: { authorizationUrl: 'https://control.example.test/identity/authorize?client_id=console&state=fixture' } };
    throw new Error('Unexpected request ' + path);
  }, { mode: 'oidc', signinLabel: 'Continue to sign in' });
  assert.equal(h.document.querySelector('#login-form').hidden, true);
  assert.equal(h.document.querySelector('#oidc-login-form button').textContent, 'Continue to sign in');
  assert.ok(h.document.querySelector('#signin-description').textContent.includes('next screen'));
  await h.document.querySelector('#oidc-login-form').dispatch('submit'); await h.flush();
  assert.equal(h.location.navigated, 'https://control.example.test/identity/authorize?client_id=console&state=fixture');
  assert.equal(h.requests.filter(r => r.path === '/api/login').length, 0);
});

test('provider display text is rendered without creating markup', async () => {
  const label = '<img src=x onerror=alert(1)>';
  const h = await harness('overview', async path => {
    if (path === '/api/session') return { status: 401 };
    throw new Error('Unexpected request ' + path);
  }, { mode: 'oidc', signinLabel: label });
  const button = h.document.querySelector('#oidc-login-form button');
  assert.equal(button.textContent, label);
  assert.equal(button.querySelector('img'), null);
});

test('reader permissions disable user changes and show effective role', async () => {
  const h = await harness('users', async path => {
    if (path === '/api/session') return { body: { authenticated: true, csrfToken: 'reader-csrf', permissions: { canRead: true, canWrite: false }, user: { name: 'Reader Example' } } };
    if (path === '/api/users') return { body: { users: [{ id: '1', name: 'alice' }] } };
    throw new Error('Unexpected request ' + path);
  }, 'oidc');
  assert.ok(h.document.querySelector('#session-identity').textContent.includes('Reader Example · Read-only'));
  for (const label of ['Add user', 'Create key', 'Remove']) {
    assert.equal(h.findButton(label).disabled, true);
    await h.findButton(label).dispatch('click');
  }
  assert.equal(h.document.querySelector('#dialog').open, false);
  assert.equal(h.requests.filter(r => !['GET', 'HEAD'].includes(r.method)).length, 0);
});

test('reader policy is read-only and cannot create an editable draft', async () => {
  const h = await harness('policy', async path => {
    if (path === '/api/session') return { body: { authenticated: true, csrfToken: 'reader-csrf', permissions: { canRead: true, canWrite: false } } };
    if (path === '/api/policy') return { body: { policy: '{"acls":[]}', revision: 'revision-1' } };
    if (path === '/api/access') return { body: accessView([]) };
    throw new Error('Unexpected request ' + path);
  }, 'oidc');
  await h.findButton('Policy text').dispatch('click'); await h.flush();
  const editor = h.document.querySelector('textarea');
  assert.equal(editor.readOnly, true);
  editor.value = 'changed'; await editor.dispatch('input');
  assert.equal(h.findButton('Save policy').disabled, true);
  await h.findButton('Save policy').dispatch('click');
  assert.equal(h.requests.filter(r => r.method === 'PUT').length, 0);
});

test('login clears the token, keeps authentication in cookies, and attaches CSRF to changes', async () => {
  let authenticated = false;
  const h = await harness('users', async (path, options) => {
    if (path === '/api/session') return { status: 401 };
    if (path === '/api/login') { authenticated = true; return { body: { authenticated: true, csrfToken: 'csrf-fixture', permissions: { canRead: true, canWrite: true } } }; }
    if (path === '/api/users' && options.method === 'POST') return { body: { user: { id: '2' } } };
    if (path === '/api/users') return { body: { users: [] } };
    throw new Error('Unexpected request ' + path);
  });
  const input = h.document.querySelector('#login-token'); input.value = 'admin-secret-fixture';
  await h.document.querySelector('#login-form').dispatch('submit'); await h.flush();
  assert.equal(authenticated, true);
  assert.equal(input.value, '');
  assert.equal(h.document.querySelector('#signin').hidden, true);
  await h.findButton('Add user').dispatch('click');
  h.document.querySelector('#field-name').value = 'alice';
  await h.document.querySelector('#user-form').dispatch('submit'); await h.flush();
  const request = h.requests.find(request => request.path === '/api/users' && request.method === 'POST');
  assert.equal(request.headers['X-CSRF-Token'], 'csrf-fixture');
  assert.equal(request.credentials, 'same-origin');
  assert.equal(request.mode, 'same-origin');
  assert.ok(!h.document.root.textContent.includes('admin-secret-fixture'));
});

test('enrollment secrets disappear on explicit dismissal and never appear in key lists', async () => {
  const user = { id: '1', name: 'alice' };
  const h = await harness('keys', async (path, options) => {
    if (path === '/api/session') return { body: { authenticated: true, csrfToken: 'csrf-fixture', permissions: { canRead: true, canWrite: true } } };
    if (path === '/api/users') return { body: { users: [user] } };
    if (path.startsWith('/api/keys?')) return { body: { keys: [{ id: '7', userId: '1', secret: 'must-never-be-listed', expiresAt: '2099-01-01T00:00:00Z' }] } };
    if (path === '/api/keys' && options.method === 'POST') return { body: { key: { id: '8' }, secret: 'one-time-secret-fixture' } };
    throw new Error('Unexpected request ' + path);
  });
  assert.ok(!h.document.root.textContent.includes('must-never-be-listed'));
  await h.findButton('Add a device').dispatch('click'); await h.flush();
  await h.document.querySelector('#key-form').dispatch('submit'); await h.flush();
  const dialog = h.document.querySelector('#dialog');
  assert.equal(dialog.open, true);
  assert.ok(dialog.textContent.includes('one-time-secret-fixture'));
  await h.findButton('Copy key').dispatch('click');
  assert.equal(h.selection.node?.textContent, 'one-time-secret-fixture');
  assert.ok(dialog.textContent.includes('Ctrl+C to copy'));
  await dialog.dispatch('cancel');
  assert.equal(dialog.open, true, 'Escape must not silently dismiss the only copy');
  await h.findButton('I have saved the key').dispatch('click');
  assert.equal(dialog.open, false);
  assert.equal(h.document.querySelector('#dialog-content').childNodes.length, 0);
  assert.ok(!h.document.root.textContent.includes('one-time-secret-fixture'));
});

test('a server key comes with join commands that are cleared with the dialog', async () => {
  let created = null;
  const h = await harness('devices', async (path, options) => {
    if (path === '/api/session') return { body: { authenticated: true, csrfToken: 'csrf-fixture', permissions: { canRead: true, canWrite: true } } };
    if (path === '/api/devices') return { body: { devices: [] } };
    if (path === '/api/users') return { body: { users: [] } };
    if (path === '/api/keys' && options.method === 'POST') { created = JSON.parse(options.body); return { body: { key: { id: '9' }, secret: 'server-secret-fixture', controlURL: 'https://control.example.test' } }; }
    throw new Error('Unexpected request ' + path);
  });
  await h.findButton('Add a device').dispatch('click'); await h.flush();
  h.document.querySelector('#field-hostname').value = 'homeserver';
  h.document.querySelector('#field-exitNode').checked = true;
  h.document.querySelector('#field-routes').value = '192.168.1.0/24';
  await h.document.querySelector('#key-form').dispatch('submit'); await h.flush();
  assert.deepEqual(created.tags, ['tag:server']);
  assert.equal(created.allowMembers, true);
  assert.equal(created.userId, undefined, 'a server key belongs to its tag, not a person');
  const dialog = h.document.querySelector('#dialog');
  const commands = dialog.querySelectorAll('.secret-box')[1].textContent;
  for (const part of ['tailscale.com/install.sh', '--login-server=https://control.example.test', '--auth-key=server-secret-fixture', '--hostname=homeserver', '--advertise-exit-node', '--advertise-routes=192.168.1.0/24', 'net.ipv4.ip_forward = 1']) assert.ok(commands.includes(part), part);
  await h.findButton('I have saved the key').dispatch('click');
  assert.equal(dialog.open, false);
  assert.ok(!h.document.root.textContent.includes('server-secret-fixture'));
});

test('a mistyped local network is refused before any key is made', async () => {
  const h = await harness('devices', async (path, options) => {
    if (path === '/api/session') return { body: { authenticated: true, csrfToken: 'csrf-fixture', permissions: { canRead: true, canWrite: true } } };
    if (path === '/api/devices') return { body: { devices: [] } };
    if (path === '/api/users') return { body: { users: [] } };
    throw new Error('Unexpected request ' + path + ' ' + options.method);
  });
  await h.findButton('Add a device').dispatch('click'); await h.flush();
  h.document.querySelector('#field-routes').value = '192.168.1.0';
  await h.document.querySelector('#key-form').dispatch('submit'); await h.flush();
  assert.ok(h.document.querySelector('#dialog').textContent.includes('Write local networks like 192.168.1.0/24.'));
  assert.ok(!h.requests.some(request => request.path === '/api/keys'));
});

test('a device offering an exit node and a local network can be approved', async () => {
  let approval = null;
  const device = { id: '4', name: 'homeserver', tags: ['tag:server'], ips: ['100.64.0.5'], availableRoutes: ['0.0.0.0/0', '::/0', '192.168.1.0/24'], approvedRoutes: [] };
  const h = await harness('devices', async (path, options) => {
    if (path === '/api/session') return { body: { authenticated: true, csrfToken: 'csrf-fixture', permissions: { canRead: true, canWrite: true } } };
    if (path === '/api/devices') return { body: { devices: [device] } };
    if (path === '/api/devices/4/routes') { approval = JSON.parse(options.body); return { body: { device } }; }
    throw new Error('Unexpected request ' + path);
  });
  assert.ok(h.document.root.textContent.includes('Exit node: approve'));
  assert.ok(h.document.root.textContent.includes('Local networks: approve'));
  assert.ok(h.document.root.textContent.includes('tag:server'), 'a tagged device shows its tag as the owner');
  await h.findButton('Manage').dispatch('click'); await h.flush();
  h.document.querySelector('#field-route-0').checked = true;
  h.document.querySelector('#field-route-1').checked = true;
  await h.findButton('Save approvals').dispatch('click'); await h.flush();
  assert.deepEqual(approval, { routes: ['0.0.0.0/0', '::/0', '192.168.1.0/24'], allowMembers: true });
});

test('policy conflict keeps the draft and blocks another stale save', async () => {
  const h = await harness('policy', async (path, options) => {
    if (path === '/api/session') return { body: { authenticated: true, csrfToken: 'csrf-fixture', permissions: { canRead: true, canWrite: true } } };
    if (path === '/api/policy' && options.method === 'PUT') return { status: 409, body: { code: 'revision_conflict', error: 'Policy changed' } };
    if (path === '/api/policy') return { body: { policy: '{"acls":[]}', revision: 'revision-1' } };
    if (path === '/api/access') return { body: accessView([]) };
    throw new Error('Unexpected request ' + path);
  });
  await h.findButton('Policy text').dispatch('click'); await h.flush();
  const editor = h.document.querySelector('textarea'); editor.value = '// My draft\n{"acls":[]}'; await editor.dispatch('input');
  const save = h.findButton('Save policy'); assert.equal(save.disabled, false);
  await save.dispatch('click'); await h.flush();
  assert.equal(editor.value, '// My draft\n{"acls":[]}');
  assert.equal(save.disabled, true);
  editor.value += '\n'; await editor.dispatch('input');
  assert.equal(save.disabled, true, 'editing after a conflict must not re-enable a stale revision');
  assert.ok(h.document.root.textContent.includes('Your draft is still here'));
});

test('API-controlled device labels render as inert text', async () => {
  const hostile = '<img src=x onerror=alert(1)>';
  const h = await harness('devices', async path => {
    if (path === '/api/session') return { body: { authenticated: true, csrfToken: 'csrf-fixture', permissions: { canRead: true, canWrite: true } } };
    if (path === '/api/devices') return { body: { devices: [{ id: '1', name: hostile, ips: [], userName: 'alice' }] } };
    throw new Error('Unexpected request ' + path);
  });
  assert.ok(h.document.root.textContent.includes(hostile));
  assert.equal(h.document.root.querySelectorAll('img').length, 0);
});

test('an unavailable upstream is not presented as an empty network', async () => {
  const h = await harness('devices', async path => {
    if (path === '/api/session') return { body: { authenticated: true, csrfToken: 'csrf-fixture', permissions: { canRead: true, canWrite: true } } };
    if (path === '/api/devices') return { status: 502, body: { error: 'Network service unavailable' } };
    throw new Error('Unexpected request ' + path);
  });
  assert.ok(h.document.root.textContent.includes('Unable to load this information'));
  assert.ok(h.document.root.textContent.includes('Network service unavailable'));
  assert.ok(!h.document.root.textContent.includes('No devices yet'));
});

test('logout removes secret material and authenticated page data', async () => {
  const h = await harness('keys', async (path, options) => {
    if (path === '/api/session') return { body: { authenticated: true, csrfToken: 'csrf-fixture', permissions: { canRead: true, canWrite: true } } };
    if (path === '/api/users') return { body: { users: [{ id: '1', name: 'alice' }] } };
    if (path.startsWith('/api/keys?')) return { body: { keys: [] } };
    if (path === '/api/keys' && options.method === 'POST') return { body: { key: { id: '8' }, secret: 'logout-secret-fixture' } };
    if (path === '/api/logout') return { body: {} };
    throw new Error('Unexpected request ' + path);
  });
  await h.findButton('Add a device').dispatch('click'); await h.flush();
  await h.document.querySelector('#key-form').dispatch('submit'); await h.flush();
  assert.ok(h.document.root.textContent.includes('logout-secret-fixture'));
  await h.document.querySelector('#logout').dispatch('click'); await h.flush();
  assert.equal(h.document.querySelector('#signin').hidden, false);
  assert.equal(h.document.querySelector('#page').childNodes.length, 0);
  assert.equal(h.document.querySelector('#dialog-content').childNodes.length, 0);
  assert.ok(!h.document.root.textContent.includes('logout-secret-fixture'));
});

test('a malformed successful inventory response is not displayed as an empty network', async () => {
  const h = await harness('devices', async path => {
    if (path === '/api/session') return { body: { authenticated: true, csrfToken: 'csrf-fixture', permissions: { canRead: true, canWrite: true } } };
    if (path === '/api/devices') return { invalidJSON: true };
    throw new Error('Unexpected request ' + path);
  });
  assert.ok(h.document.root.textContent.includes('Unable to load this information'));
  assert.ok(h.document.root.textContent.includes('invalid response'));
  assert.ok(!h.document.root.textContent.includes('No devices yet'));
});

for (const failure of ['invalid JSON', 'network interruption', 'timeout']) {
  test('a mutation with ' + failure + ' reports an uncertain outcome without retrying', async () => {
    const h = await harness('users', async (path, options) => {
      if (path === '/api/session') return { body: { authenticated: true, csrfToken: 'csrf-fixture', permissions: { canRead: true, canWrite: true } } };
      if (path === '/api/users' && options.method === 'POST') {
        if (failure === 'invalid JSON') return { status: 201, invalidJSON: true };
        if (failure === 'network interruption') throw new TypeError('Network unavailable');
        const error = new Error('Aborted'); error.name = 'AbortError'; throw error;
      }
      if (path === '/api/users') return { body: { users: [] } };
      throw new Error('Unexpected request ' + path);
    });
    await h.findButton('Add user').dispatch('click');
    h.document.querySelector('#field-name').value = 'alice';
    await h.document.querySelector('#user-form').dispatch('submit'); await h.flush();
    assert.equal(h.document.querySelector('#dialog').open, true);
    assert.ok(h.document.querySelector('.form-error').textContent.includes('The operation may have completed. Inspect current state before retrying.'));
    assert.ok(!h.document.querySelector('#notification').textContent.includes('User added.'));
    assert.equal(h.requests.filter(request => request.path === '/api/users' && request.method === 'POST').length, 1);
  });
}

test('a delayed 401 from a previous session cannot sign out a new session', async () => {
  let finishOldRequest;
  let deviceRequests = 0;
  const h = await harness('devices', async (path, options) => {
    if (path === '/api/session') return { body: { authenticated: true, csrfToken: 'csrf-session-a', permissions: { canRead: true, canWrite: true } } };
    if (path === '/api/logout') return { body: {} };
    if (path === '/api/login') return { body: { authenticated: true, csrfToken: 'csrf-session-b', permissions: { canRead: true, canWrite: true } } };
    if (path === '/api/devices') {
      if (++deviceRequests === 1) return new Promise(resolve => { finishOldRequest = resolve; });
      return { body: { devices: [{ id: '2', name: 'Session B device', ips: [] }] } };
    }
    throw new Error('Unexpected request ' + path + ' ' + options.method);
  });
  await h.document.querySelector('#logout').dispatch('click');
  h.document.querySelector('#login-token').value = 'session-b-token';
  await h.document.querySelector('#login-form').dispatch('submit'); await h.flush();
  assert.ok(h.document.querySelector('#page').textContent.includes('Session B device'));
  finishOldRequest({ status: 401, body: { error: 'Expired old session' } }); await h.flush();
  assert.equal(h.document.querySelector('#signin').hidden, true);
  assert.equal(h.document.querySelector('#app').hidden, false);
  assert.ok(h.document.querySelector('#page').textContent.includes('Session B device'));
});

test('the gateway page explains how to turn the gateway on', async () => {
  const h = await harness('gateway', async path => {
    if (path === '/api/session') return { body: { authenticated: true, csrfToken: 'csrf-fixture', permissions: { canRead: true, canWrite: true } } };
    if (path === '/api/gateway') return { body: { enabled: false } };
    throw new Error('Unexpected request ' + path);
  });
  assert.ok(h.document.root.textContent.includes('This network has no gateway'));
  assert.ok(h.document.root.textContent.includes('covee gateway'));
});

test('destinations through the gateway are listed, added and limited to people', async () => {
  const saved = [];
  const gateway = {
    enabled: true, revision: 'rev-1',
    settings: { entries: [{ id: 'azure', label: 'Azure private networks', destinations: ['10.20.0.0/16', 'kv.vault.azure.net'], users: [] }],
      dns: [{ domain: 'vault.azure.net', resolvers: ['168.63.129.16'] }] },
    status: { device: { id: '12', name: 'gateway', online: true }, problem: '',
      routes: [{ route: '10.20.0.0/16', entries: ['azure'], offered: true, approved: true }, { route: '10.60.7.4/32', entries: ['azure'], offered: true, approved: false }],
      hosts: [{ name: 'kv.vault.azure.net', addresses: ['10.60.7.4'] }], dns: { applied: true } },
  };
  const h = await harness('gateway', async (path, options) => {
    if (path === '/api/session') return { body: { authenticated: true, csrfToken: 'csrf-fixture', permissions: { canRead: true, canWrite: true } } };
    if (path === '/api/gateway' && options.method === 'PUT') { saved.push(JSON.parse(options.body)); return { body: gateway }; }
    if (path === '/api/gateway') return { body: gateway };
    if (path === '/api/users') return { body: { users: [{ id: '1', name: 'alice@example.com' }, { id: '2', name: 'bob@example.com', displayName: 'Bob' }] } };
    throw new Error('Unexpected request ' + path + ' ' + options.method);
  });
  const text = h.document.root.textContent;
  assert.ok(text.includes('Azure private networks'));
  assert.ok(text.includes('kv.vault.azure.net → 10.60.7.4'), 'a host name shows its addresses');
  assert.ok(text.includes('1 of 2 active'));
  assert.ok(text.includes('Everyone in the network'));
  assert.ok(text.includes('vault.azure.net'));

  await h.findButton('Add destination').dispatch('click'); await h.flush();
  h.document.querySelector('#field-label').value = 'MongoDB Atlas';
  h.document.querySelector('#field-destinations').value = 'cluster0-shard-00-00.abc.mongodb.net\n203.0.113.7';
  const everyone = h.document.querySelector('#field-everyone');
  everyone.checked = false; await everyone.dispatch('change');
  h.document.querySelector('#field-person-1').checked = true;
  await h.document.querySelector('#gateway-form').dispatch('submit'); await h.flush();
  assert.equal(saved.length, 1);
  assert.equal(saved[0].revision, 'rev-1');
  assert.deepEqual(saved[0].dns, gateway.settings.dns);
  assert.deepEqual(saved[0].entries[1], { id: '', label: 'MongoDB Atlas', destinations: ['cluster0-shard-00-00.abc.mongodb.net', '203.0.113.7'], users: ['bob@example.com'] });
  assert.deepEqual(saved[0].entries[0], gateway.settings.entries[0], 'other entries are sent unchanged');
});

const hostsSession = canWrite => ({ body: { authenticated: true, csrfToken: 'csrf-fixture', permissions: { canRead: true, canWrite }, user: { name: 'Admin', role: canWrite ? 'Covee.Admin' : 'Covee.Reader' } } });
const hostsFixture = () => ({ enabled: true, domain: 'mesh.test', revision: 'rev-1', problem: '', hostsDevice: { name: 'hosts', online: true },
  devices: [{ name: 'mac-mini', online: true }, { name: 'pi', online: false }],
  hosts: [
    { name: 'grafana', device: 'mac-mini', port: 8080, path: '/a', scheme: 'http', verify: true, url: 'https://grafana.mesh.test', status: 'online' },
    { name: 'nas', device: 'pi', port: 443, path: '', scheme: 'https', verify: false, url: 'https://nas.mesh.test', status: 'offline' },
    { name: 'old', device: 'gone', port: 80, path: '', scheme: 'http', verify: true, url: 'https://old.mesh.test', status: 'missing' },
  ] });
const hostsHarness = (data, saved, reply, canWrite = true) => harness('hosts', async (path, options) => {
  if (path === '/api/session') return hostsSession(canWrite);
  if (path === '/api/hosts' && options.method === 'PUT') { saved.push(JSON.parse(options.body)); return reply ? reply() : { body: { ...data, warnings: [] } }; }
  if (path === '/api/hosts') return { body: data };
  throw new Error('Unexpected request ' + path);
});
const typeIn = (h, id, value) => { h.document.querySelector(id).value = value; };

test('the hosts page explains how to add the first host', async () => {
  const h = await hostsHarness({ enabled: false }, []);
  assert.ok(h.document.root.textContent.includes('Add the first host with the covee command'));
  assert.ok(h.document.root.textContent.includes('covee host add'));
  assert.equal(h.findButton('Add host'), undefined);
});

test('hosts are listed with where they go and how their device is', async () => {
  const h = await hostsHarness(hostsFixture(), []);
  const text = h.document.root.textContent;
  for (const part of ['grafana.mesh.test', 'mac-mini:8080/a', 'Device online', 'Device offline', 'Device removed', 'HTTPS, certificate not checked']) assert.ok(text.includes(part), part);
});

test('a reader sees the hosts but cannot change them', async () => {
  const h = await hostsHarness(hostsFixture(), [], null, false);
  assert.ok(h.document.root.textContent.includes('grafana.mesh.test'));
  const add = h.findButton('Add host');
  assert.ok(!add || add.disabled || add.hidden);
});

test('adding a host sends the whole list, tidied, with its revision', async () => {
  const saved = [];
  const h = await hostsHarness(hostsFixture(), saved);
  await h.findButton('Add host').dispatch('click'); await h.flush();
  typeIn(h, '#field-host-name', ' Jupyter ');
  h.document.querySelector('#field-host-device').value = 'pi';
  typeIn(h, '#field-host-port', '8888');
  typeIn(h, '#field-host-path', 'lab/');
  await h.document.querySelector('#host-form').dispatch('submit'); await h.flush();
  assert.equal(saved.length, 1);
  assert.equal(saved[0].revision, 'rev-1');
  assert.equal(saved[0].hosts.length, 4);
  assert.deepEqual({ ...saved[0].hosts[3] }, { name: 'jupyter', device: 'pi', port: 8888, path: '/lab/', scheme: 'http', verify: true });
  assert.deepEqual({ ...saved[0].hosts[0] }, { name: 'grafana', device: 'mac-mini', port: 8080, path: '/a', scheme: 'http', verify: true }, 'other hosts are sent unchanged, without their page fields');
});

test('bad hosts are refused in the form, before the server', async () => {
  const saved = [];
  const h = await hostsHarness(hostsFixture(), saved);
  await h.findButton('Add host').dispatch('click'); await h.flush();
  const submit = async () => { await h.document.querySelector('#host-form').dispatch('submit'); await h.flush(); };
  const error = () => h.document.querySelector('.form-error');
  for (const [name, port, why] of [['a.b', '80', 'one word'], ['hosts', '80', 'network uses itself'], ['grafana', '80', 'already a host named'], ['ok', '0', '1 to 65535'], ['ok', '70000', '1 to 65535'], ['ok', '', '1 to 65535']]) {
    typeIn(h, '#field-host-name', name); typeIn(h, '#field-host-port', port);
    await submit();
    assert.ok(error().textContent.includes(why), name + ' ' + port + ': ' + error().textContent);
  }
  assert.equal(saved.length, 0);
});

test('editing keeps the name and can turn on https without certificate checks', async () => {
  const saved = [];
  const h = await hostsHarness(hostsFixture(), saved);
  await h.findButton('Edit').dispatch('click'); await h.flush();
  assert.equal(h.document.querySelector('#field-host-name').disabled, true);
  assert.equal(h.document.querySelector('#field-host-name').value, 'grafana');
  typeIn(h, '#field-host-port', '3000');
  h.document.querySelector('#field-host-path').value = '/';
  h.document.querySelector('#field-host-https').checked = true;
  h.document.querySelector('#field-host-skip').checked = true;
  await h.document.querySelector('#host-form').dispatch('submit'); await h.flush();
  assert.deepEqual({ ...saved[0].hosts[0] }, { name: 'grafana', device: 'mac-mini', port: 3000, path: '', scheme: 'https', verify: false });
  assert.equal(saved[0].hosts.length, 3);
});

test('removing a host sends the list without it', async () => {
  const saved = [];
  const h = await hostsHarness(hostsFixture(), saved);
  await h.findButton('Remove').dispatch('click'); await h.flush();
  await h.findButton('Remove host').dispatch('click'); await h.flush();
  assert.deepEqual([...saved[0].hosts].map(host => host.name), ['nas', 'old']);
});

test('the server’s refusal is shown in the form and the form stays open', async () => {
  const h = await hostsHarness(hostsFixture(), [], () => ({ status: 400, body: { code: 'invalid_input', error: 'mac-mini is already the name of a device in this network; choose another name' } }));
  await h.findButton('Add host').dispatch('click'); await h.flush();
  typeIn(h, '#field-host-name', 'ok'); typeIn(h, '#field-host-port', '80');
  await h.document.querySelector('#host-form').dispatch('submit'); await h.flush();
  assert.ok(h.document.querySelector('.form-error').textContent.includes('already the name of a device'));
  assert.ok(h.document.querySelector('#host-form'));
});

test('a host that left the list is never mistaken for another one', async () => {
  const saved = [];
  const data = hostsFixture();
  const h = await hostsHarness(data, saved);
  await h.findButton('Remove').dispatch('click'); await h.flush();
  data.hosts.shift(); // grafana went while the dialog was open
  await h.findButton('Remove host').dispatch('click'); await h.flush();
  assert.equal(saved.length, 0);
  assert.ok(h.document.root.textContent.includes('no longer in the list'));
});

test('warnings from a removal are shown', async () => {
  const data = hostsFixture();
  const h = await hostsHarness(data, [], () => ({ body: { warnings: ['Host old: No device named gone in this network'] } }));
  await h.findButton('Remove').dispatch('click'); await h.flush();
  await h.findButton('Remove host').dispatch('click'); await h.flush();
  assert.ok(h.document.root.textContent.includes('Host old: No device named gone'));
});

test('an offline hosts device is shown as a problem', async () => {
  const h = await hostsHarness({ ...hostsFixture(), hostsDevice: { name: 'hosts', online: false } }, []);
  assert.ok(h.document.root.textContent.includes('The hosts device is offline'));
});

test('a stale gateway save says to refresh', async () => {
  const gateway = { enabled: true, revision: 'old', settings: { entries: [], dns: [] }, status: { device: null, routes: [], hosts: [], dns: { applied: true } } };
  const h = await harness('gateway', async (path, options) => {
    if (path === '/api/session') return { body: { authenticated: true, csrfToken: 'csrf-fixture', permissions: { canRead: true, canWrite: true } } };
    if (path === '/api/gateway' && options.method === 'PUT') return { status: 409, body: { code: 'revision_conflict', error: 'changed' } };
    if (path === '/api/gateway') return { body: gateway };
    throw new Error('Unexpected request ' + path);
  });
  assert.ok(h.document.root.textContent.includes('has not joined the network yet'));
  await h.findButton('Add domain').dispatch('click'); await h.flush();
  h.document.querySelector('#field-domain').value = 'vault.azure.net';
  await h.document.querySelector('#gateway-dns-form').dispatch('submit'); await h.flush();
  assert.ok(h.document.querySelector('#dialog').textContent.includes('changed since this page loaded'));
});

test('people read as their names and emails, not their account IDs', async () => {
  const users = [{ id: '1', name: 'u0a1b', displayName: 'Pat Example', email: 'pat@example.com' }, { id: '2', name: 'u2c3d', displayName: 'Covee user' }];
  const gateway = { enabled: true, revision: 'rev-1', settings: { entries: [{ id: 'kv', label: 'Key Vault', destinations: ['10.60.7.4'], users: ['u0a1b'] }], dns: [] },
    status: { device: { id: '12', name: 'gateway', online: true }, problem: '', routes: [{ route: '10.60.7.4/32', entries: ['kv'], offered: true, approved: true }], hosts: [], dns: { applied: true } } };
  const respond = async path => {
    if (path === '/api/session') return { body: { authenticated: true, csrfToken: 'csrf-fixture', permissions: { canRead: true, canWrite: true } } };
    if (path === '/api/gateway') return { body: gateway };
    if (path === '/api/users') return { body: { users } };
    throw new Error('Unexpected request ' + path);
  };
  const page = await harness('gateway', respond);
  const row = page.document.root.querySelectorAll('tr').find(node => node.textContent.includes('Key Vault'));
  assert.ok(row.textContent.includes('Pat Example') && !row.textContent.includes('u0a1b'), 'the gateway names who may use an entry');
  await page.findButton('Edit').dispatch('click'); await page.flush();
  const people = page.document.querySelector('#gateway-people').textContent;
  assert.ok(people.includes('Pat Example · pat@example.com') && people.includes('Covee user · u2c3d'), people);

  const list = await harness('users', respond);
  const pat = list.document.root.querySelectorAll('tr').find(node => node.textContent.includes('Pat Example'));
  assert.ok(pat.textContent.includes('pat@example.com') && !pat.textContent.includes('u0a1b'), 'a person with an email needs no ID');
});

// --- Home, Access rules, device filters, Settings -----------------------------

const people = [{ id: '1', name: 'u0a1b', displayName: 'Pat Example', email: 'pat@example.com' }, { id: '2', name: 'sam@example.com', email: 'sam@example.com' }];
const spanText = (node, text) => node.querySelector('span')?.textContent === text;

test('the sidebar groups the pages and names the network this console manages', async () => {
  const h = await harness('settings', async path => {
    if (path === '/api/session') return administrator;
    if (path === '/api/network') return { body: { controlURL: 'https://covee.example.com', consoleURLs: ['https://console.mesh.example.com'], signIn: 'token', signInLabel: '', gateway: true, hosts: false } };
    throw new Error('Unexpected request ' + path);
  });
  const nav = h.document.querySelector('#navigation').childNodes.map(node => node.textContent);
  assert.deepEqual(nav, ['Home', 'Network', 'Devices', 'People', 'Access', 'Services', 'Gateway', 'Hosts', 'Admin', 'Device keys', 'Activity', 'Settings']);
  assert.equal(h.document.querySelector('#network-name').textContent, 'covee.example.com');
  const text = h.document.root.textContent;
  for (const want of ['https://covee.example.com', 'https://console.mesh.example.com', 'An administrator token', 'covee auth add <network> google', 'covee backup <network>', 'covee list shows it'])
    assert.ok(text.includes(want), 'settings lack ' + want);
  const facts = h.document.root.querySelectorAll('dd').map(node => node.textContent);
  assert.ok(facts.some(fact => fact.startsWith('On')) && facts.some(fact => fact.startsWith('Off')), 'the gateway is on and hosts are off: ' + facts);
  // A command is copied whole, as text.
  const box = h.document.root.querySelectorAll('.command').find(node => node.textContent === 'covee status <network>');
  const copy = box.parentNode.querySelectorAll('button').find(node => spanText(node, 'Copy'));
  await copy.dispatch('click'); await h.flush();
  assert.equal(h.selection.node, box, 'without a clipboard the command is selected for copying');
});

test('a network name the coordinator made up is shown as text, and a missing one falls back', async () => {
  const hostile = await harness('audit', async path => {
    if (path === '/api/session') return administrator;
    if (path === '/api/network') return { body: { controlURL: 'javascript:<img src=x onerror=alert(1)>' } };
    if (path === '/api/audit') return { body: { events: [] } };
    throw new Error('Unexpected request ' + path);
  });
  assert.equal(hostile.document.root.querySelectorAll('img').length, 0);
  assert.equal(hostile.document.querySelector('#network-name').textContent, 'Your network');
});

test('home says what needs an administrator and takes them there', async () => {
  const devices = [
    { id: '1', name: 'studio', userName: 'pat@example.com', userId: '1', online: true, ips: ['100.64.0.1'], availableRoutes: ['0.0.0.0/0', '::/0', '192.168.1.0/24'], approvedRoutes: [] },
    { id: '2', name: 'old-laptop', userName: 'sam@example.com', userId: '2', expired: true, ips: ['100.64.0.2'] },
    { id: '3', name: 'nas', tags: ['tag:server'], online: true, ips: ['100.64.0.3'], availableRoutes: ['10.20.0.0/16'], approvedRoutes: ['10.20.0.0/16'] },
  ];
  const h = await harness('overview', async path => {
    if (path === '/api/session') return administrator;
    if (path === '/api/devices') return { body: { devices } };
    if (path === '/api/users') return { body: { users: people } };
    if (path === '/api/access') return { body: accessView([accessRule([everyone], ['tag:server'])]) };
    throw new Error('Unexpected request ' + path);
  });
  const text = h.document.root.textContent;
  for (const want of ['2 of 3 devices online', 'Needs you', 'studio offers an exit node and the local network 192.168.1.0/24', 'Devices can’t reach each other yet', '1 device needs to sign in again'])
    assert.ok(text.includes(want), 'home lacks: ' + want);
  assert.ok(!text.includes('nas offers'), 'what is approved already needs nobody');
  assert.equal(h.document.root.querySelectorAll('.todo').length, 3);

  // What waits for approval opens with the approval first.
  await h.findButton('Review').dispatch('click'); await h.flush();
  const dialog = h.document.querySelector('#dialog-content');
  assert.ok(dialog.textContent.includes('What this device shares'));
  assert.equal(dialog.querySelector('.dialog-body').childNodes[0].className, 'route-section first');
  assert.ok(dialog.querySelector('#field-route-0'));
  await dialog.querySelector('.close-button').dispatch('click');

  // Devices whose sign-in expired are one click away.
  await h.findButton('Show').dispatch('click'); await h.flush();
  assert.equal(h.location.hash, '#devices');
  const rows = h.document.root.querySelectorAll('tbody tr');
  assert.equal(rows.length, 1);
  assert.ok(rows[0].textContent.includes('old-laptop') && rows[0].textContent.includes('Sign-in expired'));
  assert.ok(h.document.root.textContent.includes('1 of 3 devices'));
});

test('home asks for nothing when rules let devices reach each other, and never guesses about rules it could not read', async () => {
  const devices = [{ id: '1', name: 'studio', userName: 'pat@example.com', userId: '1', online: true, ips: [] }, { id: '2', name: 'phone', userName: 'pat@example.com', userId: '1', online: true, ips: [] }];
  let access = { body: accessView([accessRule([everyone], ['autogroup:self'])]) };
  const respond = async path => {
    if (path === '/api/session') return administrator;
    if (path === '/api/devices') return { body: { devices } };
    if (path === '/api/users') return { body: { users: people } };
    if (path === '/api/access') return access;
    throw new Error('Unexpected request ' + path);
  };
  const calm = await harness('overview', respond);
  assert.ok(calm.document.root.textContent.includes('Nothing needs you'));
  assert.equal(calm.document.root.querySelectorAll('.todo').length, 0);
  assert.ok(calm.findButton('Choose who can reach what') === undefined, 'no rule is asked for when one is there');

  access = { status: 502, body: { error: 'Network service unavailable' } };
  const unknown = await harness('overview', respond);
  assert.ok(unknown.document.root.textContent.includes('Some network information is unavailable'));
  assert.ok(!unknown.document.root.textContent.includes('can’t reach each other'), 'unknown rules are not reported as no rules');

  access = { body: accessView([], { readable: false }) };
  const broken = await harness('overview', respond);
  assert.ok(!broken.document.root.textContent.includes('can’t reach each other'), 'a policy that cannot be read is not reported as no rules');
});

test('the device list filters by what an administrator looks for', async () => {
  const devices = [
    { id: '1', name: 'studio', userName: 'pat@example.com', userId: '1', online: true, ips: ['100.64.0.1'], availableRoutes: ['192.168.1.0/24'], approvedRoutes: [] },
    { id: '2', name: 'pats-iphone', userName: 'pat@example.com', userId: '1', online: false, ips: ['100.64.0.2'] },
    { id: '3', name: 'nas', tags: ['tag:server'], online: true, ips: ['100.64.0.3'] },
  ];
  const h = await harness('devices', async path => {
    if (path === '/api/session') return administrator;
    if (path === '/api/devices') return { body: { devices } };
    throw new Error('Unexpected request ' + path);
  });
  const shown = () => h.document.root.querySelectorAll('tbody tr').map(row => row.querySelector('.identity-name').textContent);
  const chip = text => h.document.root.querySelectorAll('.chip').find(node => spanText(node, text));
  assert.deepEqual(shown(), ['studio', 'pats-iphone', 'nas']);
  assert.deepEqual(h.document.root.querySelectorAll('.chip').map(node => node.textContent), ['All3', 'Online2', 'To approve1', 'Sign-in expired0', 'Servers1']);
  assert.ok(h.document.root.textContent.includes('studio offers the local network 192.168.1.0/24'), 'what waits for approval is said above the list');
  await chip('To approve').dispatch('click');
  assert.deepEqual(shown(), ['studio']);
  assert.equal(chip('To approve').getAttribute('aria-pressed'), 'true');
  await chip('Servers').dispatch('click');
  assert.deepEqual(shown(), ['nas']);
  await chip('Sign-in expired').dispatch('click');
  assert.deepEqual(shown(), []);
  assert.ok(h.document.root.textContent.includes('No devices here'));
  await h.findButton('Show all devices').dispatch('click');
  assert.deepEqual(shown(), ['studio', 'pats-iphone', 'nas']);
  // A phone and a server get their own pictures.
  const kinds = h.document.root.querySelectorAll('.identity-icon').map(node => node.className);
  assert.deepEqual(kinds, ['identity-icon laptop', 'identity-icon phone', 'identity-icon server']);
});

test('people are listed with how many devices each has', async () => {
  const devices = [{ id: '1', name: 'studio', userId: '1' }, { id: '2', name: 'phone', userId: '1' }, { id: '3', name: 'nas', userId: '2', tags: ['tag:server'] }];
  const h = await harness('users', async path => {
    if (path === '/api/session') return administrator;
    if (path === '/api/users') return { body: { users: people } };
    if (path === '/api/devices') return { body: { devices } };
    throw new Error('Unexpected request ' + path);
  });
  const rows = h.document.root.querySelectorAll('tbody tr');
  assert.ok(rows[0].textContent.includes('Pat Example') && rows[0].textContent.includes('2 devices'));
  assert.ok(rows[1].textContent.includes('0 devices'), 'a tagged device belongs to nobody: ' + rows[1].textContent);
  assert.equal(rows[0].querySelector('.identity-icon').textContent, 'PE');
  assert.equal(rows[1].querySelectorAll('.identity-detail').length, 0, 'an email shown as the name is not repeated');
});

test('rules read as sentences, with people by name, and Covee’s own rules cannot be removed', async () => {
  const hostile = '<img src=x onerror=alert(1)>@';
  const rules = [
    accessRule([everyone], ['tag:server']),
    accessRule(['u0a1b@', hostile], ['192.168.1.0/24', 'autogroup:internet'], ['tcp:22', '443']),
    accessRule([everyone], ['tag:covee-hosts'], ['tcp:443'], { keptBy: 'covee' }),
    accessRule([everyone], ['10.9.0.0/16'], ['*'], { keptBy: 'gateway' }),
    accessRule([everyone], ['10.20.0.0/16'], ['*'], { plain: false }),
  ];
  const h = await harness('policy', async path => {
    if (path === '/api/session') return administrator;
    if (path === '/api/access') return { body: accessView(rules, { other: { acls: 1, ssh: 2 } }) };
    if (path === '/api/users') return { body: { users: people } };
    throw new Error('Unexpected request ' + path);
  });
  const rows = h.document.root.querySelectorAll('.rule');
  assert.equal(rows.length, 5);
  assert.equal(rows[0].querySelector('.rule-sentence').textContent, 'Everyonecan reachserverson every port');
  const second = rows[1].textContent;
  assert.ok(second.includes('Pat Example') && !second.includes('u0a1b'), 'a person is shown by name: ' + second);
  assert.ok(second.includes(hostile) && second.includes('the internet, through an exit node') && second.includes('on ports tcp:22, 443'), second);
  assert.equal(h.document.root.querySelectorAll('img').length, 0);
  assert.ok(rows[2].textContent.includes('Kept by Covee') && rows[2].querySelectorAll('button').length === 0);
  assert.ok(rows[3].querySelectorAll('button').some(node => spanText(node, 'Kept by the gateway')));
  assert.ok(rows[4].textContent.includes('Changed as policy text') && rows[4].querySelectorAll('button').length === 0);
  assert.equal(h.document.root.querySelectorAll('button').filter(node => spanText(node, 'Remove')).length, 2);
  assert.ok(h.document.root.textContent.includes('2 rules for signing in to servers over SSH and 1 rule in the older form'));
  // The common choices show what is on already.
  assert.equal(h.document.querySelector('#choice-0').checked, false);
  assert.equal(h.document.querySelector('#choice-2').checked, true, 'everyone reaches servers');
  assert.ok(h.document.root.querySelectorAll('.choice')[2].textContent.includes('Everyone can reach servers'));
});

test('a common choice is one switch: on adds its rule, off removes it', async () => {
  const servers = accessRule([everyone], ['tag:server']);
  const all = accessRule([everyone], [everyone]);
  const sent = [];
  const h = await harness('policy', async (path, options) => {
    if (path === '/api/session') return administrator;
    if (path === '/api/access') return { body: accessView([servers]) };
    if (path === '/api/users') return { body: { users: people } };
    if (path === '/api/access/rules') { sent.push([path, JSON.parse(options.body)]); return { body: accessView([servers, all], { revision: revisionB }) }; }
    if (path === '/api/access/rules/remove') { sent.push([path, JSON.parse(options.body)]); return { body: accessView([servers]) }; }
    throw new Error('Unexpected request ' + path);
  });
  let choice = h.document.querySelector('#choice-0');
  assert.ok(choice.parentNode.textContent.includes('Everyone’s devices can reach each other'));
  choice.checked = true; await choice.dispatch('change'); await h.flush();
  assert.deepEqual(sent[0], ['/api/access/rules', { rule: { src: [everyone], dst: [everyone], ip: ['*'] }, revision: revisionA }]);
  assert.equal(h.requests.find(request => request.path === '/api/access/rules').headers['X-CSRF-Token'], 'csrf-fixture');
  assert.equal(h.document.root.querySelectorAll('.rule').length, 2, 'the list shows the rules the server answered with');
  assert.equal(h.document.querySelector('#notification').textContent, 'Rule added.');
  // The next change is sent with the revision the server answered with.
  choice = h.document.querySelector('#choice-0');
  assert.equal(choice.checked, true);
  choice.checked = false; await choice.dispatch('change'); await h.flush();
  assert.deepEqual(sent[1], ['/api/access/rules/remove', { rule: { src: [everyone], dst: [everyone], ip: ['*'] }, revision: revisionB }]);
  assert.equal(h.document.root.querySelectorAll('.rule').length, 1);
  assert.equal(h.document.querySelector('#choice-0').checked, false);
});

test('a change the server refuses puts the switch back and says why', async () => {
  const h = await harness('policy', async path => {
    if (path === '/api/session') return administrator;
    if (path === '/api/access') return { body: accessView([]) };
    if (path === '/api/users') return { body: { users: people } };
    if (path === '/api/access/rules') return { status: 409, body: { code: 'revision_conflict', error: 'The rules changed since this page loaded them. Refresh and try again.' } };
    throw new Error('Unexpected request ' + path);
  });
  const choice = h.document.querySelector('#choice-1');
  choice.checked = true; await choice.dispatch('change'); await h.flush();
  assert.equal(choice.checked, false);
  assert.equal(choice.disabled, false);
  assert.ok(h.document.root.textContent.includes('The rules changed since this page loaded them. Refresh and try again.'));
  assert.equal(h.document.root.querySelectorAll('.rule').length, 0);
});

test('a reader sees the rules and can change none of them', async () => {
  const h = await harness('policy', async path => {
    if (path === '/api/session') return reader;
    if (path === '/api/access') return { body: accessView([accessRule([everyone], [everyone])]) };
    if (path === '/api/users') return { body: { users: people } };
    throw new Error('Unexpected request ' + path);
  }, 'oidc');
  const choice = h.document.querySelector('#choice-0');
  assert.equal(choice.checked, true);
  assert.equal(choice.disabled, true);
  choice.checked = false; await choice.dispatch('change'); await h.flush();
  assert.equal(h.findButton('Add a rule').disabled, true);
  await h.findButton('Add a rule').dispatch('click');
  assert.equal(h.document.querySelector('#rule-form'), null);
  assert.equal(h.findButton('Remove').disabled, true);
  await h.findButton('Remove').dispatch('click');
  assert.equal(h.requests.filter(request => request.method === 'POST').length, 0);
});

test('a rule of one’s own says who reaches what on which ports', async () => {
  const sent = [];
  const existing = accessRule([everyone], ['tag:server']);
  let answer = () => ({ body: accessView([existing, accessRule(['u0a1b@'], ['192.168.1.0/24', '10.0.0.5'], ['tcp:22', '443'])], { revision: revisionB }) });
  const h = await harness('policy', async (path, options) => {
    if (path === '/api/session') return administrator;
    if (path === '/api/access') return { body: accessView([existing]) };
    if (path === '/api/users') return { body: { users: people } };
    if (path === '/api/access/rules') { sent.push(JSON.parse(options.body)); return answer(); }
    throw new Error('Unexpected request ' + path);
  });
  await h.findButton('Add a rule').dispatch('click'); await h.flush();
  const $ = id => h.document.querySelector(id);
  const form = $('#rule-form'), error = form.querySelector('.form-error');
  const set = async (id, value, event = 'change') => { $(id).value = value; await $(id).dispatch(event); };
  // Only what the choice needs is shown.
  assert.equal($('#rule-address').hidden, true);
  assert.equal($('#rule-ports').hidden, true);
  assert.ok(form.querySelector('.rule-preview').textContent.includes('Everyonecan reacheveryone’s deviceson every port'));

  // Everyone → servers is there already.
  await set('#rule-what', 'tag');
  await form.dispatch('submit'); await h.flush();
  assert.ok(error.textContent.includes('already there') && !error.hidden);

  // Chosen people need a person, an address needs an address, some ports need a port.
  await set('#rule-who', 'people');
  await form.dispatch('submit'); await h.flush();
  assert.ok(error.textContent.includes('Choose at least one person'));
  $('#field-rule-person-0').checked = true; await $('#field-rule-person-0').dispatch('change');
  await set('#rule-what', 'address');
  assert.equal($('#rule-address').hidden, false);
  await form.dispatch('submit'); await h.flush();
  assert.ok(error.textContent.includes('Write the address'));
  await set('#rule-address', '192.168.1.0/24, 10.0.0.5', 'input');
  await set('#rule-scope', 'some');
  await form.dispatch('submit'); await h.flush();
  assert.ok(error.textContent.includes('Write at least one port'));
  assert.equal(sent.length, 0, 'nothing is sent until the rule is whole');
  await set('#rule-ports', 'tcp:22 443', 'input');
  const preview = form.querySelector('.rule-preview').textContent;
  assert.ok(preview.includes('Pat Example') && preview.includes('192.168.1.0/24') && preview.includes('on ports tcp:22, 443'), preview);

  // The server's refusal stays in the form.
  answer = () => ({ status: 400, body: { code: 'rule_refused', error: 'The coordinator did not accept this rule. Check that every person, tag and address in it exists in this network.' } });
  await form.dispatch('submit'); await h.flush();
  assert.ok(error.textContent.includes('did not accept this rule'));
  assert.ok($('#rule-form'), 'the form stays open');
  answer = () => ({ body: accessView([existing, accessRule(['u0a1b@'], ['192.168.1.0/24', '10.0.0.5'], ['tcp:22', '443'])], { revision: revisionB }) });
  await form.dispatch('submit'); await h.flush();
  assert.deepEqual(sent[1], { rule: { src: ['u0a1b@'], dst: ['192.168.1.0/24', '10.0.0.5'], ip: ['tcp:22', '443'] }, revision: revisionA });
  assert.equal($('#rule-form'), null);
  assert.equal(h.document.root.querySelectorAll('.rule').length, 2);
  assert.ok(h.document.root.querySelectorAll('.rule')[1].textContent.includes('Pat Example'));
});

test('their own devices is refused for devices with a tag, which have no owner', async () => {
  const h = await harness('policy', async path => {
    if (path === '/api/session') return administrator;
    if (path === '/api/access') return { body: accessView([]) };
    if (path === '/api/users') return { body: { users: people } };
    throw new Error('Unexpected request ' + path);
  });
  await h.findButton('Add a rule').dispatch('click'); await h.flush();
  const $ = id => h.document.querySelector(id);
  $('#rule-who').value = 'tag'; await $('#rule-who').dispatch('change');
  $('#rule-what').value = 'self'; await $('#rule-what').dispatch('change');
  await $('#rule-form').dispatch('submit'); await h.flush();
  assert.ok($('#rule-form').querySelector('.form-error').textContent.includes('Devices with a tag have no owner'));
  assert.equal(h.requests.filter(request => request.method === 'POST').length, 0);
});

test('removing a rule asks first and sends that rule', async () => {
  const mine = accessRule(['u0a1b@'], ['tag:server'], ['tcp:22']);
  let removed = null;
  const h = await harness('policy', async (path, options) => {
    if (path === '/api/session') return administrator;
    if (path === '/api/access') return { body: accessView([mine]) };
    if (path === '/api/users') return { body: { users: people } };
    if (path === '/api/access/rules/remove') { removed = JSON.parse(options.body); return { body: accessView([], { revision: revisionB }) }; }
    throw new Error('Unexpected request ' + path);
  });
  await h.findButton('Remove').dispatch('click'); await h.flush();
  const dialog = h.document.querySelector('#dialog-content');
  assert.ok(dialog.textContent.includes('Remove this rule?') && dialog.textContent.includes('Pat Example'));
  assert.equal(removed, null, 'nothing is removed before the administrator confirms');
  await h.findButton('Remove rule').dispatch('click'); await h.flush();
  assert.deepEqual(removed, { rule: { src: ['u0a1b@'], dst: ['tag:server'], ip: ['tcp:22'] }, revision: revisionA });
  assert.equal(h.document.root.querySelectorAll('.rule').length, 0);
  assert.ok(h.document.root.textContent.includes('No rules yet'));
});

test('a policy with a mistake sends the administrator to the policy text', async () => {
  const h = await harness('policy', async path => {
    if (path === '/api/session') return administrator;
    if (path === '/api/access') return { body: accessView([], { readable: false }) };
    if (path === '/api/users') return { body: { users: people } };
    if (path === '/api/policy') return { body: { policy: '{"grants": [', revision: 'revision-1' } };
    throw new Error('Unexpected request ' + path);
  });
  assert.ok(h.document.root.textContent.includes('Open Policy text to correct it'));
  assert.equal(h.findButton('Add a rule').disabled, true);
  assert.equal(h.document.querySelector('#choice-0'), null);
  await h.findButton('Policy text').dispatch('click'); await h.flush();
  assert.equal(h.document.querySelector('textarea').value, '{"grants": [');
});

test('leaving the policy text for the rules keeps an unsaved draft unless the administrator discards it', async () => {
  const h = await harness('policy', async path => {
    if (path === '/api/session') return administrator;
    if (path === '/api/access') return { body: accessView([]) };
    if (path === '/api/users') return { body: { users: people } };
    if (path === '/api/policy') return { body: { policy: '{"grants": []}', revision: 'revision-1' } };
    throw new Error('Unexpected request ' + path);
  });
  await h.findButton('Policy text').dispatch('click'); await h.flush();
  const editor = h.document.querySelector('textarea');
  editor.value = '// draft'; await editor.dispatch('input');
  const leaving = h.findButton('Rules').dispatch('click'); await h.flush();
  assert.ok(h.document.querySelector('#dialog-content').textContent.includes('Leave your policy draft?'));
  await h.findButton('Keep editing').dispatch('click'); await leaving; await h.flush();
  assert.equal(h.document.querySelector('textarea').value, '// draft');
  const going = h.findButton('Rules').dispatch('click'); await h.flush();
  await h.findButton('Discard draft').dispatch('click'); await going; await h.flush();
  assert.equal(h.document.querySelector('textarea'), null);
  assert.ok(h.document.querySelector('#choice-0'), 'the rules are shown');
});
