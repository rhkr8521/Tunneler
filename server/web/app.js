'use strict';
(() => {
/* ===== 언어와 테마 ===== */
const store = {
  get: k => { try { return localStorage.getItem('tunneler.' + k); } catch { return null; } },
  set: (k, v) => { try { v == null ? localStorage.removeItem('tunneler.' + k) : localStorage.setItem('tunneler.' + k, v); } catch { /* 저장소를 쓸 수 없는 환경 */ } },
};
const KO = (store.get('lang') || (navigator.language.toLowerCase().startsWith('ko') ? 'ko' : 'en')) === 'ko';
const L = (ko, en) => (KO ? ko : en);
document.documentElement.lang = KO ? 'ko' : 'en';
if (store.get('theme')) document.documentElement.dataset.theme = store.get('theme');

const REASONS = {
  network: L('서버에 연결할 수 없습니다.', 'Cannot reach the server.'),
  bad_channel_name: L('이름을 입력하세요.', 'Enter a name.'),
  bad_webhook_slack: L('슬랙 웹훅 주소가 아닙니다. https://hooks.slack.com/으로 시작하는 주소를 넣으세요.', 'Not a Slack webhook URL. It starts with https://hooks.slack.com/.'),
  bad_webhook_discord: L('디스코드 웹훅 주소가 아닙니다. https://discord.com/api/webhooks/로 시작하는 주소를 넣으세요.', 'Not a Discord webhook URL. It starts with https://discord.com/api/webhooks/.'),
  bad_recipients: L('받는 주소를 확인하세요. 10개까지 넣을 수 있습니다.', 'Check the recipient addresses. Up to 10 are allowed.'),
  bad_smtp_host: L('SMTP 서버 주소와 포트를 확인하세요.', 'Check the SMTP server and port.'),
  bad_smtp_login: L('계정과 비밀번호를 모두 입력하세요.', 'Enter both the account and the password.'),
  bad_sender: L('보내는 주소에 메일 주소를 넣으세요.', 'Enter an email address to send from.'),
  password_again: L('메일 서버나 계정을 바꾸면 비밀번호를 다시 입력해야 합니다.', 'Enter the password again when you change the mail server or account.'),
  bad_rule_value: L('기준 값을 확인하세요.', 'Check the limits.'),
  too_many_channels: L('받을 곳은 20개까지 추가할 수 있습니다.', 'You can add up to 20 destinations.'),
  too_many_tests: L('잠시 후 다시 보내세요.', 'Try again in a moment.'),
  webhook_refused: L('웹훅 주소가 맞지 않거나 삭제됐습니다.', 'The webhook is wrong or was deleted.'),
  service_error: L('상대 서비스에 문제가 있습니다.', 'The service is having problems.'),
  too_busy: L('상대 서비스가 잠시 막았습니다. 곧 다시 보냅니다.', 'The service asked to slow down. It is retried soon.'),
  cannot_reach: L('상대 서버에 연결하지 못했습니다.', 'Could not connect to the other server.'),
  smtp_no_tls: L('메일 서버가 암호화를 지원하지 않아 비밀번호를 보내지 않았습니다. 메일 서버에서 TLS를 켜세요.', 'The mail server does not support encryption, so the password was not sent. Turn on TLS there.'),
  smtp_cert: L('메일 서버의 인증서를 믿을 수 없습니다. 인증서에 있는 주소를 쓰고, 정식 인증서를 넣으세요.', 'The mail server’s certificate is not trusted. Use the name in the certificate and a certificate from a public authority.'),
  smtp_login: L('메일 서버가 계정이나 비밀번호를 거절했습니다.', 'The mail server rejected the account or password.'),
  smtp_recipient: L('메일 서버가 받는 주소를 거절했습니다.', 'The mail server rejected the recipient.'),
  smtp_refused: L('메일 서버가 메일을 거절했습니다.', 'The mail server refused the message.'),
  tunnel_offline: L('클라이언트가 연결되어 있지 않습니다.', 'The client is not connected.'),
  port_unavailable: L('이미 사용 중이거나 열 수 없는 포트입니다.', 'That port is in use or cannot be opened.'),
  bad_rule: L('IP 주소 또는 CIDR 형식이 아닙니다', 'Not a valid IP address or CIDR range'),
  too_many_rules: L('IP를 5,000개까지 차단할 수 있습니다. 대역(예: 203.0.113.0/24)으로 묶어 보세요.', 'You can block up to 5,000 entries. Try grouping them into ranges such as 203.0.113.0/24.'),
  bad_country_rule: L('국가 설정을 확인하세요.', 'Check the country settings.'),
  no_country: L('국가를 하나 이상 고르세요.', 'Choose at least one country.'),
  geo_unavailable: L('국가 데이터를 내려받지 못해 저장하지 않았습니다. 서버가 인터넷(cdn.jsdelivr.net)에 연결되는지 확인하세요.', 'Not saved: the country data could not be downloaded. Check that the server can reach cdn.jsdelivr.net.'),
  bad_schedule: L('요일과 시간을 확인하세요.', 'Check the days and times.'),
  bad_tunnel_name: L('터널 이름은 1~64자로 입력하세요.', 'Enter a tunnel name of 1 to 64 characters.'),
  bad_hostname: L('호스트명을 확인하세요. 예: app.example.com', 'Check the hostname, for example app.example.com.'),
  hostname_is_dashboard: L('대시보드가 쓰는 주소입니다. 앞에 이름을 붙여 주세요.', 'The dashboard uses that address. Add a name in front of it.'),
  hostname_taken: L('다른 터널이 쓰고 있는 호스트명입니다.', 'Another tunnel already uses that hostname.'),
  duplicate_route: L('같은 대상의 경로가 이미 있습니다.', 'A route for that target already exists.'),
  bad_path: L('경로 정규식이 올바르지 않습니다.', 'The path is not a valid regular expression.'),
  bad_service: L('서비스 주소를 확인하세요. 예: localhost:8080', 'Check the service address, for example localhost:8080.'),
  service_has_path: L('서비스에는 주소와 포트만 입력하세요. 경로는 방문자가 요청한 그대로 전달됩니다.', 'Enter only the address and port. The visitor’s path is passed through as is.'),
  bad_host_header: L('Host 헤더 값을 확인하세요.', 'Check the Host header.'),
  bad_server_name: L('인증서 이름을 확인하세요.', 'Check the certificate name.'),
  bad_connect_timeout: L('연결 제한 시간은 1~300초입니다.', 'The connect timeout must be 1 to 300 seconds.'),
  bad_user_name: L('아이디는 영문, 숫자와 . _ @ + - 만 쓸 수 있고 64자까지입니다.', 'Use letters, digits and . _ @ + - only, up to 64 characters.'),
  duplicate_user: L('이미 있는 아이디입니다.', 'That username already exists.'),
  bad_user_password: L('비밀번호는 8자 이상이어야 합니다.', 'The password needs at least 8 characters.'),
  bad_token_name: L('토큰 이름은 1~64자로 입력하세요.', 'Enter a token name of 1 to 64 characters.'),
  bad_access: L('로그인 설정을 확인하세요.', 'Check the sign-in settings.'),
  bad_bypass: L('로그인을 건너뛸 IP를 확인하세요. 예: 203.0.113.0/24', 'Check the IP addresses that skip sign-in, for example 203.0.113.0/24.'),
  bad_key_name: L('키 이름은 1~64자로 입력하세요.', 'Enter a key name of 1 to 64 characters.'),
  too_many_keys: L('키를 더 만들 수 없습니다.', 'No more keys can be created.'),
  turn_not_running: L('TURN 서버가 실행 중이 아닙니다.', 'The TURN server is not running.'),
  too_many_routes: L('터널 하나에 경로를 200개까지 만들 수 있습니다.', 'A tunnel can have up to 200 routes.'),
  routes_changed: L('다른 곳에서 경로가 바뀌었습니다. 다시 시도하세요.', 'The routes changed elsewhere. Try again.'),
  not_found: L('이미 삭제되었거나 없는 항목입니다.', 'That item no longer exists.'),
  cf_bad_token: L('Cloudflare가 이 토큰을 거부했습니다. 토큰 전체를 복사했는지 확인하세요.', 'Cloudflare rejected this token. Check that you copied all of it.'),
  cf_no_zones: L('이 토큰으로 볼 수 있는 도메인이 없습니다. Cloudflare에서 사용 중인 도메인을 토큰 권한에 포함하세요.', 'This token cannot see any domain. Include an active Cloudflare domain in its permissions.'),
  cf_unreachable: L('Cloudflare에 연결할 수 없습니다. 잠시 뒤 다시 시도하세요.', 'Cannot reach Cloudflare. Try again shortly.'),
  cf_forbidden: L('Cloudflare가 토큰을 거부했습니다. 만료되었거나 DNS 편집 권한이 없습니다. 도메인 화면에서 토큰을 바꾸세요.', 'Cloudflare refused the token. It has expired or cannot edit DNS. Replace it on the Domains page.'),
  cf_error: L('Cloudflare가 요청을 처리하지 못했습니다', 'Cloudflare could not process the request'),
  cf_not_connected: L('Cloudflare에 연결되어 있지 않거나 등록되지 않은 주소입니다.', 'Cloudflare is not connected, or the address is not registered.'),
  cf_no_base_domain: L('서버 도메인이 없습니다. 서버에서 sudo tunneler-server setup을 먼저 실행하세요.', 'This server has no domain. Run sudo tunneler-server setup on it first.'),
  servers_need_cloudflare: L('서버 도메인이 Cloudflare에 연결되어 있어야 합니다. 도메인에서 먼저 연결하세요.', 'The server domain has to be connected to Cloudflare. Connect it under Domains first.'),
  servers_need_https: L('대시보드를 HTTPS로 연 뒤 다시 시도하세요.', 'Open the dashboard over HTTPS and try again.'),
  too_many_servers: L('서버를 더 추가할 수 없습니다.', 'No more servers can be added.'),
  server_outside_zone: L('서버 주소는 서버 도메인과 같은 Cloudflare 도메인에 있어야 합니다.', 'The server address must be under the same Cloudflare domain.'),
  dns_record_exists: L('이 주소의 DNS 레코드가 이미 있습니다. 다른 주소를 쓰거나 Cloudflare에서 지우세요.', 'A DNS record already exists for this address. Use another one, or delete it in Cloudflare.'),
  shared_is_proxied: L('Cloudflare에서 서버 도메인의 프록시(주황 구름)를 끄세요. 켜져 있으면 서버를 나눠 쓸 수 없습니다.', 'Turn off the Cloudflare proxy (orange cloud) for the server domain. Traffic cannot be shared while it is on.'),
  shared_needs_address: L('Cloudflare에서 서버 도메인에 A 레코드가 있어야 합니다.', 'The server domain needs an A record in Cloudflare.'),
  bad_name: L('이름은 1~40자로 입력하세요.', 'Enter a name of 1 to 40 characters.'),
  duplicate_name: L('이미 있는 이름입니다.', 'That name already exists.'),
  server_not_ready: L('이 서버가 아직 설정을 다 받지 못했습니다. 잠시 뒤 다시 시도하세요.', 'That server does not have all the settings yet. Try again shortly.'),
  last_server: L('방문자를 받는 서버가 한 대는 있어야 합니다.', 'At least one server has to take visitors.'),
  main_server: L('메인 서버는 삭제할 수 없습니다. 먼저 다른 서버를 메인으로 바꾸세요.', 'The main server cannot be removed. Make another server the main one first.'),
  others_unreachable: L('응답하지 않는 서버가 있어 바꿀 수 없습니다. 모든 서버가 켜져 있을 때 다시 시도하세요.', 'Another server is not responding. Try again when all of them are up.'),
  main_is_alive: L('메인 서버가 켜져 있습니다.', 'The main server is up.'),
  main_down: L('메인 서버가 꺼져 있어 바꿀 수 없습니다. 서버에서 이 서버를 메인으로 바꾸세요.', 'The main server is down, so nothing can be changed. Make this server the main one under Servers.'),
  unreachable: L('그 서버에 연결할 수 없습니다.', 'That server cannot be reached.'),
  cross_origin: L('다른 주소에서 온 요청이라 거부되었습니다.', 'Rejected because the request came from another origin.'),
  forbidden_by_ip: L('이 IP에서는 대시보드를 쓸 수 없습니다.', 'The dashboard is not available from this IP address.'),
};
const ALERTS = {
  bad_tunnel_token: L('삭제되었거나 교체된 터널 토큰', 'Deleted or replaced tunnel token'),
  too_many_replicas: L('복제본이 너무 많음', 'Too many replicas'),
};

/* 서비스에 연결하지 못한 이유 */
const SERVICE_ERRORS = {
  certificate_invalid: L('서비스의 인증서를 확인할 수 없습니다', 'The service’s certificate could not be verified'),
  connection_refused: L('서비스가 연결을 거부했습니다', 'The service refused the connection'),
  dns_failed: L('서비스 주소를 찾을 수 없습니다', 'The service address could not be found'),
  connect_timeout: L('서비스에 연결하는 데 너무 오래 걸립니다', 'Connecting to the service timed out'),
  app_closed_connection: L('서비스가 응답하기 전에 연결을 끊었습니다', 'The service closed the connection before responding'),
  timeout: L('서비스가 제시간에 응답하지 않았습니다', 'The service did not respond in time'),
  country_blocked: L('국가 설정에 따라 차단했습니다', 'Blocked by the country rule'),
  port_unavailable: L('서버에서 이 포트를 열 수 없습니다', 'The server could not open this port'),
};
const serviceError = code => SERVICE_ERRORS[code] || L('서비스에 연결하지 못했습니다', 'Could not reach the service') + ` (${code})`;

/* ===== 표시 형식 ===== */
const locale = KO ? 'ko-KR' : 'en-US';
function bytes(n) {
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  let i = 0;
  while (n >= 1000 && i < units.length - 1) { n /= 1000; i++; }
  return [i === 0 || n >= 100 ? Math.round(n).toLocaleString(locale) : n.toFixed(1), units[i]];
}
const size = n => bytes(n).join(' ');
const rate = n => size(n) + '/s';
const when = iso => { const d = new Date(iso); return isNaN(d) ? '-' : d.toLocaleString(locale, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }); };
function ago(iso) {
  const s = Math.max(0, (Date.now() - new Date(iso)) / 1000);
  if (isNaN(s)) return '-';
  if (s < 60) return L('방금', 'just now');
  if (s < 3600) return L(`${Math.floor(s / 60)}분`, `${Math.floor(s / 60)}m`);
  if (s < 86400) return L(`${Math.floor(s / 3600)}시간`, `${Math.floor(s / 3600)}h`);
  return L(`${Math.floor(s / 86400)}일`, `${Math.floor(s / 86400)}d`);
}
const day = iso => { const d = new Date(iso); return isNaN(d) ? '-' : d.toLocaleDateString(locale, { month: 'short', day: 'numeric', ...(d.getFullYear() !== new Date().getFullYear() && { year: 'numeric' }) }); };
const mask = t => (t.length > 12 ? t.slice(0, 4) + '…' + t.slice(-4) : t.slice(0, 2) + '…');

/* ===== DOM: 문자열은 항상 텍스트로만 넣는다 ===== */
function fill(node, attrs, children, ns) {
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value == null || value === false) continue;
    if (key.startsWith('on')) node.addEventListener(key.slice(2), value);
    else if (key === 'class') node.setAttribute('class', value);
    else if (key === 'value' && !ns) node.value = value;
    else node.setAttribute(key, value === true ? '' : value);
  }
  for (const child of children.flat(Infinity)) if (child != null && child !== false) node.append(child);
  return node;
}
const h = (tag, attrs, ...children) => fill(document.createElement(tag), attrs, children);
const s = (tag, attrs, ...children) => fill(document.createElementNS('http://www.w3.org/2000/svg', tag), attrs, children, true);
const $ = id => document.getElementById(id);
const button = (label, onclick, kind = '', attrs = {}) => h('button', { type: 'button', class: 'btn ' + kind, onclick, ...attrs }, label);
const field = (label, input, hint) => h('label', { class: 'field' }, h('span', {}, label), input, hint && h('span', { class: 'hint' }, hint));
const panel = (title, note, tools, ...body) => h('section', { class: 'panel' },
  h('header', {}, h('div', {}, h('h2', {}, title), note && h('p', {}, note)), tools && h('div', { class: 'actions' }, tools)), ...body);
const flat = (title, note, tools, ...rest) => h('section', { class: 'flat' }, h('h2', {}, title), note && h('p', { class: 'muted small' }, note), ...rest);
const body = (...children) => h('div', { class: 'body' }, ...children);
const empty = (title, ...rest) => h('div', { class: 'empty' }, h('strong', {}, title), ...rest);

/* IP가 속한 국가 */
const regionNames = lang => { const names = new Intl.DisplayNames([lang], { type: 'region' }); return code => { try { return names.of(code); } catch { return code; } }; };
const countryName = regionNames(locale), countryEnglish = regionNames('en');
const placeName = code => code === 'LAN' ? L('내부망', 'Local network') : code ? countryName(code) : '';
const country = code => code ? h('span', { class: 'cc' }, h('b', {}, code), placeName(code)) : h('span', { class: 'muted' }, '-');
const ipText = ip => h('span', { class: 'mono' }, ip);

/* 표: 좁은 화면에서는 각 칸이 제목을 달고 카드로 펼쳐진다 */
function table(columns, rows) {
  return h('div', { class: 'scroll' }, h('table', { class: 'fold' },
    h('thead', {}, h('tr', {}, columns.map(c => h('th', { scope: 'col', class: c.end && 'end' }, c.label)))),
    h('tbody', {}, rows.map(row => h('tr', row.attrs || {}, row.cells.map((cell, i) =>
      h('td', { 'data-label': columns[i].label, class: [columns[i].end && 'end', columns[i].num && 'num', (cell == null || cell === '') && 'blank'].filter(Boolean).join(' ') }, cell)))))));
}

/* 긴 목록을 쪽으로 나눈다. go(쪽)이 다시 그린 뒤에도 누른 버튼에 초점이 남는다 */
function pageFoot(page, pages, go) {
  if (pages < 2) return null;
  const step = (label, to, name) => button(label, async e => {
    const root = e.target.closest('.paged');
    await go(to);
    const again = [name, name === 'prev' ? 'next' : 'prev'].map(x => root?.querySelector(`[data-step="${x}"]`)).find(x => x && !x.disabled);
    again?.focus();
  }, '', { 'data-step': name, disabled: to < 1 || to > pages });
  return h('div', { class: 'page-foot' }, step(L('이전', 'Previous'), page - 1, 'prev'), h('span', { class: 'muted num' }, `${page} / ${pages}`), step(L('다음', 'Next'), page + 1, 'next'));
}
function paged(draw, size = 20) {  // set(목록)을 부르면 지금 쪽을 지킨 채 다시 그린다
  const holder = h('div', { class: 'paged' });
  let page = 1, list = [];
  const show = n => {
    const pages = Math.max(1, Math.ceil(list.length / size));
    page = Math.min(Math.max(n, 1), pages);
    holder.replaceChildren(...[draw(list.slice((page - 1) * size, page * size)), pageFoot(page, pages, show)].filter(Boolean));
  };
  return { holder, set(items) { list = items; show(page); return holder; }, first() { page = 1; } };
}

function toast(message, bad) {
  const node = h('div', { class: 'toast' + (bad ? ' bad' : '') }, message);
  $('toasts').append(node);
  setTimeout(() => node.remove(), bad ? 7000 : 3500);
}

function dialog(title, content, actions, wide) {
  const node = h('dialog', { class: wide && 'wide', 'aria-label': title }, h('h2', {}, title), content,
    h('div', { class: 'dialog-foot' }, actions(() => node.close())));
  node.addEventListener('close', () => node.remove());
  document.body.append(node);
  node.showModal();
  return node;
}
const confirmDialog = (title, text, label, danger = true) => new Promise(resolve => {
  let answer = false;
  dialog(title, h('p', { class: 'muted' }, text), close => [
    button(L('취소', 'Cancel'), close),
    button(label, () => { answer = true; close(); }, danger ? 'danger solid' : 'primary'),
  ]).addEventListener('close', () => resolve(answer));
});

/* ===== 서버 통신 ===== */
const signed = headers => ({ ...headers, 'X-Tunneler-Key': store.get('key') || '' });
const signedOut = () => { store.set('key', null); location.href = '/login' + location.hash; };
async function api(path, data, method, raw) {
  let response;
  try {
    response = await fetch(path, data === undefined && !method ? { headers: signed() } : {
      method: method || 'POST', headers: signed({ 'Content-Type': 'application/json' }), body: data === undefined ? undefined : JSON.stringify(data),
    });
  } catch { return { ok: false, reason: 'network' }; }
  if (response.status === 401) { signedOut(); return { ok: false, reason: 'unauthorized' }; }
  if (raw && response.ok) return { ok: true, blob: await response.blob() };
  try { return await response.json(); } catch { return { ok: false, reason: 'network' }; }
}
const explain = r => (REASONS[r.reason] || L('처리하지 못했습니다', 'Something went wrong') + ` (${r.reason})`) + (r.items && r.items.length ? `: ${r.items.join(', ')}` : '') + (r.reason === 'cf_error' && r.detail ? `: ${r.detail}` : '');
async function act(path, data, done, method) {
  const result = await api(path, data, method);
  if (result.ok) { if (done) toast(typeof done === 'function' ? done(result) : done); } else toast(explain(result), true);
  return result;
}
const busy = (label, run, kind, attrs) => {
  const node = button(label, async () => { node.disabled = true; try { await run(); } finally { node.disabled = false; } }, kind, attrs);
  return node;
};
async function copy(text) {
  try { await navigator.clipboard.writeText(text); } catch {  // http로 접속하면 clipboard API를 쓸 수 없다
    const area = h('textarea', { value: text, style: 'position:fixed;opacity:0' });
    (document.querySelector('dialog[open]') || document.body).append(area);
    area.select(); document.execCommand('copy'); area.remove();
  }
  toast(L('복사했습니다', 'Copied'));
}

/* ===== 상태 ===== */
const state = { snap: null, me: '', logs: [], bw: [], connected: false };
const WINDOW = 180;
let socket, retry = 1000, watching = '';
function watch(id) {  // 실시간 로그를 볼 터널. 보는 동안만 서버가 이벤트를 보낸다
  watching = id;
  if (socket?.readyState === 1) socket.send(JSON.stringify({ watch: id }));
}

function connect() {
  socket = new WebSocket((location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host + '/admin_ws', ['tunneler-admin', store.get('key') || 'none']);
  socket.onopen = () => { if (watching) watch(watching); };
  socket.onmessage = event => {
    const msg = JSON.parse(event.data);
    if (msg.kind === 'snapshot') {
      state.snap = msg.snapshot;
      if (msg.me) state.me = msg.me;
      if (!state.connected) { state.connected = true; retry = 1000; }
      if (!page) route(); else refresh();
      renderNav(); renderVersion(); offline(false);
    } else if (msg.kind === 'bandwidth_history') { state.bw = msg.items.slice(-WINDOW); tickers.forEach(f => f()); }
    else if (msg.kind === 'bandwidth') {
      state.bw.push(msg);
      if (state.bw.length > WINDOW) state.bw.shift();
      if (!document.hidden) tickers.forEach(f => f());
    } else if (msg.kind === 'events') { if (msg.tunnel === watching) eventSinks.forEach(f => f(msg.items, !msg.more, msg.more)); }
    else if (msg.kind === 'event') { if (msg.tunnel === watching) eventSinks.forEach(f => f([msg.event], false)); }
    else if (msg.kind === 'logs') { state.logs = msg.lines; logSinks.forEach(f => f(null)); }
    else if (msg.kind === 'log') {
      state.logs.push(msg.line);
      if (state.logs.length > 500) state.logs.shift();
      logSinks.forEach(f => f(msg.line));
    } else if (msg.kind === 'registration_alert') {
      const a = msg.alert;
      toast(L(`연결이 거부됨: ${a.tunnel || a.peer_ip} (${ALERTS[a.reason] || a.reason})`, `Connection refused: ${a.tunnel || a.peer_ip} (${ALERTS[a.reason] || a.reason})`), true);
    }
  };
  socket.onclose = event => {
    state.connected = false;
    if (event.code === SIGNED_OUT) return reconnect(0);
    offline(true);
    reconnect(retry);
  };
}
const SIGNED_OUT = 4401;  // 서버가 로그인이 끝났다고 알리는 종료 코드
let wake = () => {};
async function reconnect(wait) {
  await new Promise(r => { wake = r; setTimeout(r, wait); });
  const check = await api('/api/session');  // 로그인이 끝났으면 api()가 로그인 화면으로 보낸다
  if (check.ok) return connect();
  if (check.reason === 'unauthorized') return;
  offline(true, check.reason === 'network' ? '' : explain(check));
  retry = Math.min(retry * 1.7, 15000);
  reconnect(retry);
}
// 절전에서 깨어나거나 이 탭으로 돌아오면 기다리지 않고 바로 확인한다
const recheck = () => { if (document.hidden) return; wake(); if (state.connected) api('/api/session'); };
addEventListener('online', recheck);
document.addEventListener('visibilitychange', recheck);
function offline(on, text) {
  const problem = !on && state.snap ? serverProblem(state.snap) : '';
  $('banner').hidden = !on && !problem;
  if (!on) { if ($('banner').textContent !== problem) $('banner').textContent = problem; return; }
  $('banner').textContent = text || L('서버와 연결이 끊겼습니다. 다시 연결하는 중입니다. 아래 내용은 마지막으로 받은 값입니다.', 'Disconnected from the server. Reconnecting; the values below are the last ones received.');
}

/* ===== 화면 갱신 =====
   live(값, 그리기): 값이 바뀐 부분만 다시 그린다. 입력 중인 양식은 건드리지 않는다. */
let page = null, parts = [];
const tickers = new Set(), logSinks = new Set(), eventSinks = new Set();
function live(depends, draw) {
  const host = h('div');
  const part = { host, last: undefined, update() {
    const value = depends(state.snap), key = JSON.stringify(value);
    if (key === part.last || host.querySelector('[data-dirty]')) return;
    if (host.contains(document.activeElement) && document.activeElement.matches('input, textarea, select')) return;
    const index = host.contains(document.activeElement) ? [...host.querySelectorAll('button, a')].indexOf(document.activeElement) : -1;
    part.last = key;
    host.replaceChildren(...[draw(value)].flat().filter(Boolean));
    if (index >= 0) [...host.querySelectorAll('button, a')][index]?.focus();
  } };
  parts.push(part);
  part.update();
  return host;
}
const refresh = () => parts.forEach(p => p.update());
const dirty = form => { form.dataset.dirty = ''; };
const clean = form => { delete form.dataset.dirty; };

const NAV = [
  ['', L('터널', 'Tunnels')], ['servers', L('서버', 'Servers')], ['turn', 'TURN'], ['domains', L('도메인', 'Domains')], ['users', L('로그인', 'Sign-in')], ['stats', L('통계', 'Statistics')], ['history', L('접속 기록', 'History')], ['access', L('접근 정책', 'Access')],
  ['notice', L('알림', 'Alerts')], ['logs', L('로그', 'Logs')],
];
let navKey = '';
/* ===== 버전 ===== */
const older = (a, b) => {  // 두 버전을 숫자로 비교한다. 개발 중인 버전은 비교하지 않는다
  const [x, y] = [a, b].map(v => /^\d+\.\d+\.\d+$/.test(v) ? v.split('.').map(Number) : null);
  if (!x || !y) return false;
  const i = x.findIndex((n, k) => n !== y[k]);
  return i >= 0 && x[i] < y[i];
};
const versionText = v => h('span', {}, v, older(v, state.snap.version) && [' ', h('span', { class: 'tag warn' }, L('업데이트 필요', 'Update needed'))]);
let versionKey = '';
function renderVersion() {
  const { version, update } = state.snap, key = JSON.stringify([version, update]);
  if (key === versionKey) return;
  versionKey = key;
  const label = L(`새 버전 ${update.latest}`, `New version ${update.latest}`);
  $('version').replaceChildren(`Tunneler ${version}`, ...[update.newer ? button(label, updateDialog, 'plain small') : update.latest && h('span', { class: 'tag ok' }, L('최신 버전', 'Up to date'))].filter(Boolean));
  document.querySelector('.newver')?.remove();
  if (update.newer) $('tools').prepend(button(L(label, `Get ${update.latest}`), updateDialog, 'newver'));
}
function updateDialog() {
  const { version, update } = state.snap, command = 'sudo apt update && sudo apt install tunneler-server';
  dialog(L(`새 버전 ${update.latest}`, `New version ${update.latest}`), h('div', { class: 'stack' },
    h('dl', { class: 'details' }, h('dt', {}, L('지금 버전', 'This version')), h('dd', {}, version), h('dt', {}, L('최신 버전', 'Latest version')), h('dd', {}, update.latest)),
    h('div', {}, h('p', { style: 'margin-bottom:.5rem' }, L('서버에서 실행하세요.', 'Run this on the server.')), h('div', { class: 'command' }, h('pre', {}, command)))),
  close => [h('a', { class: 'btn', href: `https://github.com/rhkr8521/Tunneler/releases/tag/v${update.latest}`, target: '_blank', rel: 'noreferrer' }, L('바뀐 점', 'What changed')),
    button(L('닫기', 'Close'), close), button(L('명령 복사', 'Copy command'), () => copy(command), 'primary', { autofocus: true })]);
}
function renderNav() {
  const current = location.hash.replace(/^#\/?/, '').split('/')[0];
  const fresh = state.snap ? state.snap.notify.open.length : 0;
  const key = current + '|' + fresh;
  if (key === navKey) return;
  navKey = key;
  $('nav').replaceChildren(...NAV.map(([path, label]) => h('a', {
    href: '#/' + path, 'aria-current': (current === path || (path === '' && ['t', 'new'].includes(current))) && 'page',
  }, label, path === 'notice' && fresh > 0 && h('span', { class: 'count' }, fresh > 99 ? '99+' : fresh))));
  const nav = $('nav'), on = nav.querySelector('[aria-current]');  // 좁은 화면에서는 메뉴가 옆으로 넘어간다
  if (on) nav.scrollLeft = on.offsetLeft - (nav.clientWidth - on.offsetWidth) / 2;
}
function route() {
  if (!state.snap) return;
  const [name = '', ...rest] = location.hash.replace(/^#\/?/, '').split('/').map(decodeURIComponent);
  parts = []; tickers.clear(); logSinks.clear(); eventSinks.clear();
  if (watching) watch('');
  page = { '': overview, new: createPage, t: () => tunnelPage(...rest), turn: () => (rest[0] ? turnKeyPage(rest[0]) : turnPage()), servers: serversPage, domains: domainsPage, users: usersPage, stats: () => statsPage(rest[0]), history: historyPage, access: () => accessPage(rest[0]), notice: () => noticePage(rest[0]), alerts: () => noticePage('refused'), logs: logsPage }[name] || overview;
  $('view').replaceChildren(...[page()].flat());
  renderNav();
}

/* ===== 차트 ===== */
const niceMax = v => { if (v <= 0) return 1000; const p = 10 ** Math.floor(Math.log10(v)); return [1, 2, 5, 10].map(m => m * p).find(m => m >= v); };
const legend = shape => h('div', { class: 'legend' }, h('span', {}, h('i', { class: 'swatch tx' }), L('송신', 'Sent')), h('span', {}, h('i', { class: 'swatch rx' }), L('수신', 'Received')));

function liveChart(sub) {  // 최근 3분의 초당 전송량
  const H = 200, PAD = { l: 64, r: 12, t: 10, b: 24 };
  const box = h('div', { class: 'chart', tabindex: 0, role: 'img', 'aria-label': L('최근 3분의 초당 송신량과 수신량', 'Bytes sent and received per second over the last 3 minutes') });
  let hover = null, W = 0;
  const pick = p => (sub ? p.items[sub] || { tx: 0, rx: 0 } : p.total);
  function draw() {
    W = box.clientWidth || 600;
    const data = state.bw.map(p => ({ ts: p.ts, ...pick(p) }));
    const max = niceMax(Math.max(0, ...data.map(d => Math.max(d.tx, d.rx))));
    const x = i => PAD.l + (W - PAD.l - PAD.r) * ((i + WINDOW - data.length) / (WINDOW - 1));
    const y = v => PAD.t + (H - PAD.t - PAD.b) * (1 - v / max);
    const svg = s('svg', { viewBox: `0 0 ${W} ${H}`, height: H });
    for (const f of [0, .5, 1]) {
      svg.append(s('line', { class: f ? 'grid' : 'base', x1: PAD.l, x2: W - PAD.r, y1: y(max * f), y2: y(max * f) }),
        s('text', { x: PAD.l - 8, y: y(max * f) + 4, 'text-anchor': 'end' }, f ? rate(max * f) : '0'));
    }
    [[3, 'start'], [2, 'middle'], [1, 'middle'], [0, 'end']].forEach(([m, anchor]) => svg.append(
      s('text', { x: x(data.length - 1 - m * 60 + (m === 3 ? 1 : 0)), y: H - 6, 'text-anchor': anchor }, m ? L(`${m}분 전`, `${m} min ago`) : L('지금', 'Now'))));
    for (const k of ['rx', 'tx']) {
      if (data.length < 2) continue;
      const line = data.map((d, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)},${y(d[k]).toFixed(1)}`).join('');
      svg.append(s('path', { class: 'area ' + k, d: `${line}L${x(data.length - 1)},${y(0)}L${x(0)},${y(0)}Z` }), s('path', { class: 'line ' + k, d: line }));
    }
    const nodes = [svg];
    if (hover != null && data.length) {
      const i = Math.max(0, Math.min(data.length - 1, hover)), d = data[i];
      svg.append(s('line', { class: 'cross', x1: x(i), x2: x(i), y1: PAD.t, y2: H - PAD.b }));
      const tip = h('div', { class: 'tip' }, h('span', { class: 'muted' }, new Date(d.ts * 1000).toLocaleTimeString(locale)),
        ['tx', 'rx'].map(k => h('div', {}, h('i', { class: k }), h('b', {}, rate(d[k])), h('span', { class: 'muted' }, k === 'tx' ? L('송신', 'sent') : L('수신', 'received')))));
      tip.style[x(i) > W / 2 ? 'right' : 'left'] = (x(i) > W / 2 ? W - x(i) + 10 : x(i) + 10) + 'px';
      nodes.push(tip);
    }
    box.replaceChildren(...nodes);
  }
  const at = e => Math.round((e.clientX - box.getBoundingClientRect().left - PAD.l) / (W - PAD.l - PAD.r) * (WINDOW - 1)) - (WINDOW - state.bw.length);
  box.addEventListener('pointermove', e => { hover = at(e); draw(); });
  box.addEventListener('pointerleave', () => { hover = null; draw(); });
  box.addEventListener('keydown', e => {
    const step = { ArrowLeft: -1, ArrowRight: 1 }[e.key];
    if (step) { e.preventDefault(); hover = Math.max(0, Math.min(state.bw.length - 1, (hover ?? state.bw.length - 1) + step)); draw(); }
  });
  box.addEventListener('blur', () => { hover = null; draw(); });
  tickers.add(draw);
  new ResizeObserver(() => { if (box.isConnected && box.clientWidth !== W) draw(); }).observe(box);
  return box;
}

const countMax = v => { const p = 10 ** Math.floor(Math.log10(Math.max(1, v))); return [1, 2, 4, 6, 8, 10].map(m => m * p).find(m => m >= v && m % 2 === 0); };
// 막대 차트. 송신과 수신을 쌓거나, count가 있으면 그 수 하나만 그린다
function usageChart(rows, limit, { count, label = L('기간별 사용량', 'Usage by period'), ticks } = {}) {
  const H = 218, PAD = { l: 64, r: 12, t: 20, b: 24 }, text = count || size;
  const box = h('div', { class: 'chart' });
  function draw(W) {
    const max = (count ? countMax : niceMax)(Math.max(limit || 0, ...rows.map(r => r.total)));
    const y = v => PAD.t + (H - PAD.t - PAD.b) * (1 - v / max);
    const slot = (W - PAD.l - PAD.r) / Math.max(rows.length, 7), width = Math.min(24, Math.max(slot * .62, slot - 2));
    const svg = s('svg', { viewBox: `0 0 ${W} ${H}`, height: H, role: 'group', 'aria-label': label });
    for (const f of [0, .5, 1]) svg.append(s('line', { class: f ? 'grid' : 'base', x1: PAD.l, x2: W - PAD.r, y1: y(max * f), y2: y(max * f) }),
      s('text', { x: PAD.l - 8, y: y(max * f) + 4, 'text-anchor': 'end' }, f ? count ? (max * f).toLocaleString(locale) : size(max * f) : '0'));
    const every = Math.ceil(rows.length / Math.max(2, Math.floor(W / 90)));
    rows.forEach((r, i) => {
      const cx = PAD.l + slot * (i + .5), left = cx - width / 2;
      const top = (v0, v1, k) => { // 아래는 기준선에 붙이고 위쪽만 둥글게
        const y0 = y(v0) - (v0 ? 2 : 0), y1 = y(v0 + v1), round = Math.min(4, width / 2, Math.max(0, y0 - y1));
        if (!v1 || y0 <= y1) return null;
        const rr = k === 'rx' || !r.rx ? round : 0;
        return s('path', { class: 'bar ' + k, d: `M${left},${y0}V${y1 + rr}Q${left},${y1} ${left + rr},${y1}H${left + width - rr}Q${left + width},${y1} ${left + width},${y1 + rr}V${y0}Z` });
      };
      const label = `${r.key}: ${text(r.total)}` + (count ? '' : ` (${L('송신', 'sent')} ${size(r.tx)}, ${L('수신', 'received')} ${size(r.rx)})`);
      const hit = s('rect', { class: 'hit', x: cx - slot / 2, y: PAD.t, width: slot, height: H - PAD.t - PAD.b, tabindex: i === rows.length - 1 ? 0 : -1, role: 'img', 'aria-label': label });
      const show = () => {
        const tip = h('div', { class: 'tip' }, h('span', { class: 'muted' }, r.key), h('div', {}, h('b', {}, text(r.total)), !count && h('span', { class: 'muted' }, L('합계', 'total'))),
          !count && ['tx', 'rx'].map(k => h('div', {}, h('i', { class: k }), h('b', {}, size(r[k])), h('span', { class: 'muted' }, k === 'tx' ? L('송신', 'sent') : L('수신', 'received')))));
        tip.style[cx > W / 2 ? 'right' : 'left'] = (cx > W / 2 ? W - cx + slot / 2 : cx + slot / 2) + 'px';
        hide(); box.append(tip);
      };
      const hide = () => box.querySelector('.tip')?.remove();
      hit.addEventListener('pointerenter', show); hit.addEventListener('pointerleave', hide);
      hit.addEventListener('focus', show); hit.addEventListener('blur', hide);
      hit.addEventListener('keydown', e => {  // 탭 키로는 한 번만 들르고, 막대 사이는 화살표로 옮긴다
        const all = [...svg.querySelectorAll('.hit')], to = all[i + ({ ArrowLeft: -1, ArrowRight: 1 }[e.key] || NaN)];
        if (to) { e.preventDefault(); hit.setAttribute('tabindex', -1); to.setAttribute('tabindex', 0); to.focus(); }
      });
      svg.append(...[top(0, r.tx, 'tx'), top(r.tx, r.rx, 'rx')].filter(Boolean), hit);
      if (ticks ? ticks.includes(i) : (rows.length - 1 - i) % every === 0) svg.append(s('text', cx + 26 > W ? { x: W, y: H - 6, 'text-anchor': 'end' } : { x: cx, y: H - 6, 'text-anchor': 'middle' }, r.key.length > 7 && !r.key.includes(' ') ? r.key.slice(5) : r.key));
    });
    if (limit) svg.append(s('line', { class: 'limit', x1: PAD.l, x2: W - PAD.r, y1: y(limit), y2: y(limit) }),
      s('text', { x: W - PAD.r, y: y(limit) - 5, 'text-anchor': 'end' }, L(`한도 ${size(limit)}`, `Limit ${size(limit)}`)));
    box.replaceChildren(svg);
  }
  let W = 0;
  new ResizeObserver(() => { if (box.clientWidth && box.clientWidth !== W) draw(W = box.clientWidth); }).observe(box);
  return box;
}

/* ===== 터널 목록 ===== */
const publicHost = () => state.snap.base_domain || location.hostname;
const findTunnel = (id, d = state.snap) => d.tunnels.find(t => t.id === id);

function overview() {
  const figure = (label, key) => { const dd = h('dd'); return [h('div', {}, h('dt', {}, key && h('i', { class: 'swatch ' + key }), label), dd), dd]; };
  const [online, onlineValue] = figure(L('연결된 터널', 'Connected tunnels'));
  const [conns, connsValue] = figure(L('지금 접속 중', 'Connected now'));
  const [tx, txValue] = figure(L('송신', 'Sent'), 'tx');
  const [rx, rxValue] = figure(L('수신', 'Received'), 'rx');
  const put = (node, n, unit) => node.replaceChildren(String(n), unit ? h('small', {}, unit) : '');
  const tick = () => {
    const last = state.bw.at(-1)?.total || { tx: 0, rx: 0 };
    for (const [node, v] of [[txValue, last.tx], [rxValue, last.rx]]) { const [n, u] = bytes(v); put(node, n, u + '/s'); }
  };
  tickers.add(tick);
  tick();
  parts.push({ update() {
    const list = state.snap.tunnels;
    put(onlineValue, list.filter(t => t.replicas.length).length); put(connsValue, list.reduce((n, t) => n + t.visitor_count, 0), L('명', ''));
  } });
  parts.at(-1).update();

  return [
    h('div', { class: 'head' }, h('div', {}, h('h1', {}, L('터널', 'Tunnels'))),
      h('a', { class: 'btn primary', href: '#/new' }, L('터널 만들기', 'Create tunnel'))),
    h('section', { class: 'panel' }, h('dl', { class: 'figures' }, online, conns, tx, rx), h('div', { class: 'body' }, liveChart())),
    nowPanel(),
    tunnelList(),
  ];
}

/* ===== 터널 ===== */
const STATUS = {
  healthy: ['ok', L('정상', 'Healthy')], degraded: ['warn', L('일부 연결 끊김', 'Degraded')],
  down: ['bad', L('끊김', 'Down')], inactive: ['', L('연결 대기', 'Not connected yet')],
};
const statusTag = status => h('span', { class: 'tag ' + STATUS[status][0] }, STATUS[status][1]);
const tunnelUrl = (id, tab = '') => `#/t/${encodeURIComponent(id)}${tab && '/' + tab}`;
const KIND = { http: L('웹 주소', 'Web address'), tcp: L('TCP 포트', 'TCP port'), udp: L('UDP 포트', 'UDP port'), private: L('비공개 네트워크', 'Private network') };
const routeTarget = r => r.type === 'http' ? r.hostname : r.type === 'private' ? r.network : `${publicHost()}:${r.port}`;
const SERVICES = { hello_world: L('연결 시험 페이지', 'Test page') };
const routeService = r => r.type === 'private' ? '' : SERVICES[r.service] || (r.service.startsWith('http_status:') ? L(`HTTP ${r.service.slice(12)} 응답`, `Respond with HTTP ${r.service.slice(12)}`) : r.service);

function menu(items) {  // ⋯ 버튼. 표의 스크롤 영역에 잘리지 않도록 최상위 레이어에 띄운다
  const trigger = h('button', { type: 'button', class: 'btn plain more', 'aria-label': L('작업', 'Actions'), 'aria-haspopup': 'menu', onclick: e => {
    e.stopPropagation();
    const list = h('div', { class: 'menu', role: 'menu', popover: 'auto' }, items.filter(Boolean).map(([label, run, danger]) =>
      h('button', { type: 'button', role: 'menuitem', class: danger && 'danger', onclick: () => { list.hidePopover(); run(); } }, label)));
    list.addEventListener('toggle', event => { if (event.newState === 'closed') { list.remove(); if (document.activeElement === document.body) trigger.focus(); } });
    list.addEventListener('keydown', event => {
      const step = { ArrowDown: 1, ArrowUp: -1 }[event.key], all = [...list.children];
      if (step) { event.preventDefault(); all[(all.indexOf(document.activeElement) + step + all.length) % all.length].focus(); }
    });
    document.body.append(list);
    list.showPopover();
    const at = trigger.getBoundingClientRect(), box = list.getBoundingClientRect();
    list.style.left = Math.max(8, Math.min(at.right - box.width, innerWidth - box.width - 8)) + 'px';
    list.style.top = (at.bottom + box.height + 8 > innerHeight ? at.top - box.height - 4 : at.bottom + 4) + 'px';
    list.firstChild.focus();
  } }, h('span', { 'aria-hidden': 'true' }, '⋯'));
  return trigger;
}

function formDialog(title, fields, label, save, wide, extra = []) {  // save()가 { ok: false }를 돌려주면 이유를 보여 주고 열어 둔다
  const error = h('p', { class: 'form-error', role: 'alert', hidden: true }), id = 'form-' + Math.random().toString(36).slice(2);
  let close;
  const submit = h('button', { class: 'btn primary', type: 'submit', form: id }, label);
  dialog(title, h('form', { id, class: 'stack', onsubmit: async e => {
    e.preventDefault();
    submit.disabled = true;
    const result = await save();
    submit.disabled = false;
    if (result.ok) return close();
    error.textContent = result.text || explain(result); error.hidden = false;
  } }, fields, error), c => { close = c; return [button(L('취소', 'Cancel'), c), ...extra, submit]; }, wide);
}

function renameTunnel(t) {
  const name = h('input', { value: t.name, maxlength: 64, required: true });
  formDialog(L('터널 이름 바꾸기', 'Rename tunnel'), field(L('터널 이름', 'Tunnel name'), name), L('저장', 'Save'), () => api(`/api/managed/${t.id}/name`, { name: name.value }));
  name.select();
}
async function deleteTunnel(t) {
  const running = t.replicas.length ? L('지금 연결된 컴퓨터가 모두 끊기고, ', 'Connected computers are disconnected, and ') : '';
  if (!await confirmDialog(L(`${t.name} 터널을 삭제할까요?`, `Delete ${t.name}?`), running + L(`경로 ${t.routes.length}개와 토큰이 함께 삭제됩니다. 되돌릴 수 없습니다.`, `its ${t.routes.length} routes and its token are deleted. This cannot be undone.`), L('삭제', 'Delete'))) return;
  if ((await act(`/api/managed/${t.id}`, undefined, L('터널을 삭제했습니다', 'Tunnel deleted'), 'DELETE')).ok && location.hash.startsWith(tunnelUrl(t.id))) location.hash = '#/';
}

function tunnelList() {
  let search = '', status = '';
  const holder = h('div');
  const draw = () => {
    const all = state.snap.tunnels;
    if (!all.length) return holder.replaceChildren(empty(L('아직 만든 터널이 없습니다', 'No tunnels yet')));
    const rows = all.filter(t => (!search || t.name.toLowerCase().includes(search) || t.routes.some(r => routeTarget(r).includes(search))) && (!status || t.status === status));
    holder.replaceChildren(rows.length ? table(
      [{ label: L('이름', 'Name') }, { label: L('상태', 'Status') }, { label: L('복제본', 'Replicas'), end: true, num: true }, { label: L('버전', 'Version') }, { label: L('경로', 'Routes') }, { label: L('오늘 사용량', 'Today'), end: true, num: true }, { label: '', end: true }],
      rows.map(t => {
        const shown = t.routes.slice(0, 2).map(routeTarget), versions = [...new Set(t.replicas.map(r => r.version))];
        return { attrs: { class: 'link', onclick: e => { if (!e.target.closest('a, button')) location.hash = tunnelUrl(t.id); } }, cells: [
          h('a', { href: tunnelUrl(t.id), class: 'break' }, t.name), statusTag(t.status), t.replicas.length, versions.join(', ') || h('span', { class: 'muted' }, '-'),
          t.routes.length ? h('span', { class: 'ports' }, shown.map(x => h('span', { class: 'mono' }, x)), t.routes.length > 2 && h('span', { class: 'muted' }, L(`외 ${t.routes.length - 2}개`, `+${t.routes.length - 2} more`))) : h('span', { class: 'muted' }, L('없음', 'None')),
          size(t.usage.daily),
          menu([[L('경로 추가', 'Add route'), () => routeDialog(t.id)], [L('설치 명령 보기', 'Show install command'), () => { location.hash = tunnelUrl(t.id, 'connect'); }], [L('이름 바꾸기', 'Rename'), () => renameTunnel(t)], [L('삭제', 'Delete'), () => deleteTunnel(t), true]])] };
      })) : empty(L('조건에 맞는 터널이 없습니다', 'No matching tunnels')));
  };
  const box = h('input', { type: 'search', placeholder: L('이름 또는 주소 검색', 'Search name or address'), 'aria-label': L('이름 또는 주소 검색', 'Search name or address'), style: 'width:14rem', oninput: () => { search = box.value.trim().toLowerCase(); draw(); } });
  const pick = h('select', { 'aria-label': L('상태', 'Status'), style: 'width:auto', onchange: () => { status = pick.value; draw(); } }, h('option', { value: '' }, L('전체 상태', 'Any status')), Object.entries(STATUS).map(([k, [, label]]) => h('option', { value: k }, label)));
  const tools = h('div', { class: 'actions' }, box, pick);
  const part = { last: '', update() {
    const now = JSON.stringify(state.snap.tunnels.map(t => [t.id, t.name, t.status, t.replicas.map(r => r.version), t.routes, t.usage.daily]));
    if (now !== part.last) { part.last = now; tools.hidden = state.snap.tunnels.length < 2; draw(); }
  } };
  parts.push(part);
  part.update();
  return h('section', { class: 'panel' }, h('header', {}, h('h2', {}, L('내 터널', 'Your tunnels')), tools), holder);
}

/* ===== 만들기와 연결 ===== */
function createPage() {
  const name = h('input', { maxlength: 64, required: true, autocomplete: 'off', placeholder: L('예: 집 서버', 'Example: home server') });
  const error = h('p', { class: 'form-error', role: 'alert', hidden: true });
  const submit = h('button', { class: 'btn primary', type: 'submit' }, L('터널 만들기', 'Create tunnel'));
  setTimeout(() => name.focus());
  return [h('div', { class: 'head' }, h('div', {}, h('a', { class: 'back', href: '#/' }, L('← 터널 목록', '← All tunnels')), h('h1', {}, L('터널 만들기', 'Create tunnel')))),
    h('section', { class: 'panel narrow' }, h('form', { class: 'stack pad', onsubmit: async e => {
      e.preventDefault();
      submit.disabled = true;
      const r = await api('/api/managed', { name: name.value });
      submit.disabled = false;
      if (!r.ok) { error.textContent = explain(r); error.hidden = false; return; }
      for (let i = 0; i < 40 && !findTunnel(r.id); i++) await new Promise(done => setTimeout(done, 50));  // 목록 갱신을 기다린다
      location.hash = tunnelUrl(r.id, 'connect');
    } }, field(L('터널 이름', 'Tunnel name'), name), error,
    h('div', { class: 'form-foot' }, h('a', { class: 'btn', href: '#/' }, L('취소', 'Cancel')), submit)))];
}

const PLATFORMS = {
  linux: ['Linux', null, (o, t) => `curl -fsSL ${o}/install.sh | sudo bash -s -- ${t}`],
  mac: ['macOS', L('또는 터미널에서 실행하세요.', 'Or run this in Terminal.'), (o, t) => `curl -fsSL ${o}/install.sh | sudo bash -s -- ${t}`],
  windows: ['Windows', L('또는 PowerShell(관리자)에서 실행하세요.', 'Or run this in PowerShell as administrator.'), (o, t) => `$env:TUNNEL_TOKEN='${t}'; irm ${o}/install.ps1 | iex`],
  docker: ['Docker', L('Docker Desktop에서는 경로의 서비스에 localhost 대신 host.docker.internal을 쓰세요.', 'On Docker Desktop, use host.docker.internal instead of localhost in your routes.'),
    (o, t) => `docker run -d --name tunneler --restart unless-stopped --network host -e TUNNEL_TOKEN=${t} python:3.13-slim python -c "import urllib.request as u; exec(u.urlopen('${o}/run.py').read())"`],
};
const SETUPS = {
  windows: ['/TunnelerSetup.exe', L('설치 프로그램을 내려받아 실행합니다.', 'Download the installer and run it.'), L('열리는 창에 토큰을 붙여 넣고 연결을 누릅니다.', 'Paste the token into the window that opens and press Connect.')],
  mac: ['/Tunneler.pkg', L('설치 파일을 내려받아 엽니다. macOS 13 이상에서 됩니다.', 'Download the installer and open it. It needs macOS 13 or later.'),
    L('열리지 않으면 시스템 설정 > 개인정보 보호 및 보안에서 그래도 열기를 누릅니다.', 'If it is blocked, press Open Anyway in System Settings > Privacy & Security.'),
    L('설치가 끝나고 열리는 창에 토큰을 붙여 넣고 연결을 누릅니다.', 'Paste the token into the window that opens after setup and press Connect.')],
};
const guessPlatform = () => /win/i.test(navigator.userAgent) ? 'windows' : /mac/i.test(navigator.userAgent) ? 'mac' : 'linux';

function installSteps(id) {  // 운영체제 선택과 설치 명령
  const holder = h('div', { class: 'stack' });
  let platform = store.get('platform') || guessPlatform(), secret = null, shown = false;
  function draw() {
    const [, where, make] = PLATFORMS[platform];
    const command = secret && make(secret.origin, secret.token);
    holder.replaceChildren(...[
      h('div', { class: 'seg', role: 'group', 'aria-label': L('운영체제', 'Operating system') }, Object.entries(PLATFORMS).map(([key, [label]]) =>
        h('button', { type: 'button', 'aria-pressed': String(key === platform), onclick: () => { platform = key; store.set('platform', key); draw(); } }, label))),
      SETUPS[platform] && h('div', { class: 'download' }, h('ol', { class: 'steps' }, SETUPS[platform].slice(1).map(step => h('li', {}, step))),
        h('div', { class: 'actions' }, secret && button(L('토큰 복사', 'Copy token'), () => copy(secret.token)), h('a', { class: 'btn primary', href: SETUPS[platform][0] }, L('설치 프로그램 내려받기', 'Download the installer')))),
      where && h('p', {}, where),
      command ? h('div', { class: 'command' }, h('pre', {}, shown ? command : command.replace(secret.token, 'eyJ' + '•'.repeat(12))),
        h('div', { class: 'actions' }, button(shown ? L('토큰 숨기기', 'Hide token') : L('토큰 보기', 'Show token'), () => { shown = !shown; draw(); }, 'plain'), button(L('명령 복사', 'Copy command'), () => copy(command), SETUPS[platform] ? '' : 'primary'))) : h('p', { class: 'muted' }, L('불러오는 중…', 'Loading…')),
      h('p', { class: 'muted small' }, L('명령에 토큰이 들어 있으니 다른 사람에게 보내지 마세요.', 'The command contains the token. Keep it private.')),
      secret && !secret.https && h('p', { class: 'note warn' }, L('이 서버는 아직 HTTPS를 쓰지 않아 토큰과 내용이 암호화되지 않습니다. 서버에서 sudo tunneler-server setup을 실행해 HTTPS를 켜세요.', 'This server does not use HTTPS yet, so the token and your traffic are not encrypted. Run sudo tunneler-server setup on the server to turn it on.'))].filter(Boolean));
  }
  draw();
  api(`/api/managed/${id}/token`).then(r => { if (r.ok) { secret = r; draw(); } else toast(explain(r), true); });
  return holder;
}

function connectPage(id) {
  const before = new Set(findTunnel(id).replicas.map(r => r.id)), first = !before.size;
  return [h('div', { class: 'head' }, h('div', {}, h('a', { class: 'back', href: tunnelUrl(id) }, L('← 터널', '← Tunnel')), h('h1', { class: 'break' }, live(d => findTunnel(id, d)?.name, x => x)))),
  h('section', { class: 'panel narrow' }, h('div', { class: 'pad' }, installSteps(id)),
    live(d => findTunnel(id, d)?.replicas.filter(r => !before.has(r.id)).map(r => [r.hostname, r.arch, r.version]), list => h('div', { class: 'waiting' + (list?.length ? ' done' : ''), role: 'status' },
      list?.length ? [h('div', {}, h('strong', {}, L(`${list.at(-1)[0]} 연결됨`, `${list.at(-1)[0]} is connected`)), h('p', { class: 'muted small' }, list.at(-1).slice(1).join(' · '))),
        first && findTunnel(id).routes.length === 0 ? button(L('경로 추가', 'Add a route'), () => { location.hash = tunnelUrl(id, 'routes'); setTimeout(() => routeDialog(id)); }, 'primary') : h('a', { class: 'btn primary', href: tunnelUrl(id) }, L('계속', 'Continue'))]
        : [h('div', { class: 'wait-label' }, h('i', { class: 'spinner' }), L('터널 연결을 기다리는 중…', 'Waiting for the tunnel to connect…')), h('a', { class: 'btn plain', href: tunnelUrl(id) }, L('나중에 하기', 'Do this later'))])))];
}

/* ===== 터널 하나 ===== */
function tunnelPage(id, tab = '', section = '') {
  if (tab === 'connect') return connectPage(id);
  const get = d => findTunnel(id, d);
  const TABS = [['', L('개요', 'Overview')], ['routes', L('경로', 'Routes')], ['visitors', L('접속자', 'Visitors')], ['access', L('사용량과 접근', 'Usage and access')], ['logs', L('실시간 로그', 'Live log')]];
  const view = { '': () => summaryTab(id, get), routes: () => routesTab(id, get), visitors: () => visitorsTab(id, get, section), access: () => accessTab(id), logs: () => eventsTab(id) }[tab];
  return [h('div', { class: 'head' }, h('div', {}, h('a', { class: 'back', href: '#/' }, L('← 터널 목록', '← All tunnels')),
    live(d => { const t = get(d); return t && [t.name, t.status, t.last_seen]; }, v => v ? h('div', { class: 'title' }, h('h1', { class: 'break' }, v[0]), statusTag(v[1]), v[1] === 'down' && v[2] && h('span', { class: 'muted small' }, L(`마지막 연결 ${when(v[2])}`, `Last connected ${when(v[2])}`)))
      : h('h1', {}, L('삭제된 터널입니다', 'This tunnel was deleted')))),
  live(d => !!get(d), on => on && h('div', { class: 'actions' }, button(L('경로 추가', 'Add route'), () => routeDialog(id), 'primary'),
    menu([[L('복제본 추가', 'Add replica'), () => { location.hash = tunnelUrl(id, 'connect'); }], [L('이름 바꾸기', 'Rename'), () => renameTunnel(get(state.snap))], [L('토큰 교체', 'Replace token'), () => rotateToken(id)], [L('터널 삭제', 'Delete tunnel'), () => deleteTunnel(get(state.snap)), true]])))),
  h('nav', { class: 'tabs', 'aria-label': L('터널', 'Tunnel') }, TABS.map(([key, label]) => h('a', { href: tunnelUrl(id, key), 'aria-current': key === tab && 'page' }, label))),
  ...[(view || (() => summaryTab(id, get)))()].flat()];
}

async function rotateToken(id) {
  if (!await confirmDialog(L('토큰을 교체할까요?', 'Replace the token?'), L('지금 토큰은 바로 쓸 수 없게 되고 연결된 컴퓨터가 모두 끊깁니다. 각 컴퓨터에서 새 설치 명령을 다시 실행해야 합니다.', 'The current token stops working and every connected computer is disconnected. Run the new install command on each of them.'), L('교체', 'Replace'))) return;
  if ((await act(`/api/managed/${id}/token/rotate`, {}, L('토큰을 교체했습니다', 'Token replaced'))).ok) location.hash = tunnelUrl(id, 'connect');
}

function summaryTab(id, get) {
  const fact = (label, value) => h('div', {}, h('dt', {}, label), h('dd', {}, value));
  const disconnect = async (replica, name) => {
    if (await confirmDialog(name ? L(`${name} 연결을 끊을까요?`, `Disconnect ${name}?`) : L('모든 복제본의 연결을 끊을까요?', 'Disconnect every replica?'),
      L('그 컴퓨터의 클라이언트가 종료되고, 그 컴퓨터에서 서비스를 다시 시작할 때까지 연결되지 않습니다.', 'The client on that computer stops, and it stays offline until its service is restarted there.'), L('연결 끊기', 'Disconnect')))
      act(`/api/managed/${id}/disconnect`, replica ? { replica } : {}, L('연결을 끊었습니다', 'Disconnected'));
  };
  return [
    live(d => { const t = get(d); return t && [t.replicas.length, t.routes.length, t.visitor_count, t.connected_at, t.connected_at && ago(t.connected_at)]; }, v => v && h('section', { class: 'panel' }, h('dl', { class: 'figures flat' },
      fact(L('연결된 복제본', 'Replicas'), v[0]), fact(L('경로', 'Routes'), v[1]), fact(L('지금 접속 중', 'Connected now'), h('a', { href: tunnelUrl(id, 'visitors') }, v[2] + L('명', ''))), fact(L('연결된 시간', 'Uptime'), v[3] ? v[4] : '-')))),
    live(d => { const t = get(d); return t && [t.routes, t.replicas.map(r => [r.id, r.hostname]), t.name]; }, v => v && panel(L('연결 구조', 'How it is connected'), null, null, v[0].length || v[1].length ? graph(id, ...v)
      : empty(L('아직 연결된 것이 없습니다', 'Nothing is connected yet')))),
    live(d => get(d)?.replicas.map(r => [r, ago(r.connected_at)]), list => list && panel(L('복제본', 'Replicas'), null,
      [list.length > 1 && button(L('모두 연결 끊기', 'Disconnect all'), () => disconnect(), 'danger'), h('a', { class: 'btn', href: tunnelUrl(id, 'connect') }, list.length ? L('복제본 추가', 'Add replica') : L('컴퓨터 연결', 'Connect a computer'))],
      list.length ? table([{ label: L('컴퓨터', 'Computer') }, { label: L('접속 IP', 'Public IP') }, { label: L('국가', 'Country') }, { label: L('내부 IP', 'Private IP') }, { label: L('연결', 'Links') }, { label: L('버전', 'Version') }, { label: L('연결된 시간', 'Uptime'), end: true, num: true }, { label: '', end: true }],
        list.map(([r, up]) => ({ cells: [h('span', {}, h('strong', {}, r.hostname || r.id.slice(0, 8)), h('br'), h('span', { class: 'muted small mono' }, r.id.slice(0, 8))), h('span', { class: 'mono' }, r.ip), country(r.country), h('span', { class: 'mono' }, r.private_ip || '-'),
          h('span', { class: 'num' }, `${r.links}/${r.expected} `, h('span', { class: 'muted' }, r.transport.map(x => ({ websocket: 'WebSocket', quic: 'QUIC' }[x] || x)).join(', '))), h('span', {}, versionText(r.version), h('span', { class: 'muted' }, ` ${r.arch}`)), up,
          menu([[L('ID 복사', 'Copy ID'), () => copy(r.id)], [L('연결 끊기', 'Disconnect'), () => disconnect(r.id, r.hostname), true]])] }))) : empty(L('연결된 컴퓨터가 없습니다', 'No computer is connected')))),
    live(d => !!get(d), on => on && h('section', { class: 'panel' }, h('header', {}, h('h2', {}, L('실시간 전송량', 'Live traffic')), legend()), body(liveChart(id)))),
    live(d => { const t = get(d); return t && [t.created_at]; }, v => v && panel(L('터널 정보', 'Tunnel details'), null, null, body(h('dl', { class: 'details' },
      h('dt', {}, L('터널 ID', 'Tunnel ID')), h('dd', {}, h('span', { class: 'mono break' }, id), button(L('복사', 'Copy'), () => copy(id), 'plain small')),
      h('dt', {}, L('만든 날짜', 'Created')), h('dd', {}, when(v[0])),
      h('dt', {}, L('토큰', 'Token')), h('dd', {}, h('a', { href: tunnelUrl(id, 'connect') }, L('설치 명령에서 보기', 'Shown in the install command')), button(L('교체', 'Replace'), () => rotateToken(id), 'plain small')))))),
  ];
}

function graph(id, routes, replicas, name) {  // 공개 주소 - 터널 - 컴퓨터
  const ROW = 46, MAX = 7;
  const column = (items, more, kind, draw) => {
    const list = items.slice(0, items.length > MAX ? MAX - 1 : MAX).map(draw);
    if (items.length > MAX) list.push(h('a', { class: 'node muted', href: more }, L(`외 ${items.length - MAX + 1}개`, `${items.length - MAX + 1} more`)));
    return list;
  };
  const left = column(routes, tunnelUrl(id, 'routes'), 'route', r => h('a', { class: 'node' + (r.error || r.last_error ? ' bad' : ''), href: tunnelUrl(id, 'routes'), title: routeTarget(r) + (r.path || '') }, h('span', { class: 'mono' }, routeTarget(r), r.path && h('span', { class: 'muted' }, ` ${r.path}`))));
  if (!left.length) left.push(h('button', { type: 'button', class: 'node add', onclick: () => routeDialog(id) }, L('경로 추가', 'Add route')));
  const right = column(replicas, tunnelUrl(id), 'replica', ([rid, host]) => h('span', { class: 'node', title: rid }, host || rid.slice(0, 8)));
  if (!right.length) right.push(h('a', { class: 'node add', href: tunnelUrl(id, 'connect') }, L('컴퓨터 연결', 'Connect a computer')));
  const rows = Math.max(left.length, right.length), H = rows * ROW;
  const wires = (n, flip, live) => {
    const svg = s('svg', { class: 'wires' + (live ? '' : ' off'), viewBox: `0 0 80 ${H}`, preserveAspectRatio: 'none', 'aria-hidden': 'true', style: `height:${H}px` });
    for (let i = 0; i < n; i++) {
      const y = (H - n * ROW) / 2 + ROW * (i + .5), [a, b] = flip ? [H / 2, y] : [y, H / 2];
      svg.append(s('path', { d: `M0,${a}C40,${a} 40,${b} 80,${b}` }));
    }
    return svg;
  };
  return h('div', { class: 'graph' }, h('div', { class: 'col' }, left), wires(left.length, false, routes.length), h('div', { class: 'col' }, h('span', { class: 'node hub' }, name)), wires(right.length, true, replicas.length), h('div', { class: 'col' }, right));
}

/* ===== 서버 여러 대 ===== */
const SERVER_STATE = { ok: ['ok', L('정상', 'Healthy')], down: ['bad', L('응답 없음', 'Not responding')], waiting: ['warn', L('설치 대기', 'Waiting for setup')] };
const serverName = id => state.snap.servers.items.find(i => i.id === id)?.name || '';
function josa(word, pair) {  // 받침에 맞는 조사를 붙인다: josa('서울 3', '을/를')
  const [closed, open] = pair.split('/'), last = word.trim().slice(-1), code = last.charCodeAt(0) - 0xac00;
  const final = code >= 0 && code < 11172 ? code % 28 : { 0: 21, 1: 8, 3: 16, 6: 1, 7: 8, 8: 8 }[last] || 0;  // 8은 ㄹ
  return word + (final && !(final === 8 && closed === '으로') ? closed : open);
}
const clock = at => new Date(at * 1000).toLocaleTimeString(locale, { hour: '2-digit', minute: '2-digit' });
const people = n => L(`${n.toLocaleString(locale)}명`, n.toLocaleString(locale));

function serverProblem(d) {  // 화면 맨 위에 보여 줄 문제
  const { on, items, dns_error: dns } = d.servers;
  if (!on) return '';
  const down = items.filter(i => i.state === 'down'), taking = items.filter(i => i.taking && i.state === 'ok');
  const text = [];
  if (down.length) {
    const names = down.map(i => i.name).join(', ');
    text.push(down.every(i => i.out_at) && taking.length
      ? L(`${names}에 연결할 수 없습니다. 방문자는 ${josa(taking.map(i => i.name).join(', '), '으로/로')} 들어갑니다.`, `${names} cannot be reached. Visitors go to ${taking.map(i => i.name).join(', ')}.`)
      : L(`${names}에 연결할 수 없습니다.`, `${names} cannot be reached.`));
  }
  if (dns.code) text.push(L('Cloudflare의 DNS를 바꾸지 못했습니다. ', 'Could not change the DNS in Cloudflare. ') + explain({ reason: dns.code, detail: dns.detail }));
  return text.join(' ');
}

function serverTraffic(i, mode) {
  if (i.state === 'waiting') return h('span', { class: 'muted' }, '-');
  if (i.taking) return L('받는 중', 'Taking');
  return h('span', { class: 'muted' }, i.out_at ? L(`제외됨 · ${clock(i.out_at)}`, `Out since ${clock(i.out_at)}`) : i.serving && mode === 'standby' ? L('예비', 'Standby') : L('받지 않음', 'Off'));
}

function serverGraph(servers, tunnels) {  // 방문자 - 서버 - 컴퓨터
  const ROW = 46, MAX = 8, computers = new Map();
  for (const t of tunnels) for (const r of t.replicas) {
    const have = computers.get(r.id) || { name: r.hostname || r.id.slice(0, 8), servers: new Set() };
    (r.servers || []).forEach(x => have.servers.add(x));
    computers.set(r.id, have);
  }
  const shown = servers.items.filter(i => i.state !== 'waiting'), all = [...computers.values()];
  const right = all.slice(0, all.length > MAX ? MAX - 1 : MAX);
  const H = Math.max(shown.length, right.length + (all.length > MAX), 1) * ROW, at = (n, i) => (H - n * ROW) / 2 + ROW * (i + .5);
  const wires = lines => {
    const svg = s('svg', { class: 'wires', viewBox: `0 0 80 ${H}`, preserveAspectRatio: 'none', 'aria-hidden': 'true', style: `height:${H}px` });
    lines.forEach(([a, b, on]) => svg.append(s('path', { class: !on && 'off', d: `M0,${a}C40,${a} 40,${b} 80,${b}` })));
    return svg;
  };
  const count = right.length + (all.length > MAX ? 1 : 0);
  return h('div', { class: 'graph servers' },
    h('div', { class: 'col' }, h('span', { class: 'node hub' }, L('방문자', 'Visitors'))),
    wires(shown.map((i, n) => [H / 2, at(shown.length, n), i.taking && i.state === 'ok'])),
    h('div', { class: 'col' }, shown.map(i => h('span', { class: 'node' + (i.state === 'down' ? ' bad' : ''), title: i.host }, h('span', {}, i.name, i.state === 'down' && ` · ${SERVER_STATE.down[1]}`)))),
    wires(shown.flatMap((i, n) => right.map((c, m) => [at(shown.length, n), at(count, m), i.state === 'ok' && c.servers.has(i.id)]))),
    h('div', { class: 'col' }, right.map(c => h('span', { class: 'node', title: c.name }, h('span', {}, c.name))),
      all.length > MAX && h('span', { class: 'node muted' }, L(`외 ${all.length - MAX + 1}대`, `${all.length - MAX + 1} more`)),
      !all.length && h('span', { class: 'node muted' }, L('연결된 컴퓨터 없음', 'No computers'))));
}

function serversPage() {
  const facts = d => {
    const { on, items, computers } = d.servers, ready = items.filter(i => i.state !== 'waiting');
    return [on ? items.filter(i => i.state === 'ok').length : 1, on ? ready.length : 1, computers,
      d.tunnels.reduce((n, t) => n + t.visitor_count, 0),
      on ? items.reduce((n, i) => n + i.today, 0) : d.tunnels.reduce((n, t) => n + t.usage.daily, 0)];
  };
  return [
    h('div', { class: 'head' }, h('div', {}, h('h1', {}, L('서버', 'Servers'))),
      live(d => [d.servers.available, d.servers.items.length < d.servers.max, d.servers.on && !d.servers.main_ok], ([available, room, lost]) => button(L('서버 추가', 'Add server'), () => addServer(), 'primary', { disabled: !available || !room || lost }))),
    live(facts, ([up, total, computers, now, today]) => h('section', { class: 'panel' }, h('dl', { class: 'figures flat' },
      h('div', {}, h('dt', {}, L('켜진 서버', 'Servers up')), h('dd', {}, h('span', { class: up < total && 'problem' }, up), h('small', {}, L(`/ ${total}대`, `/ ${total}`)))),
      h('div', {}, h('dt', {}, L('연결된 컴퓨터', 'Computers')), h('dd', {}, computers, L(h('small', {}, '대'), ''))),
      h('div', {}, h('dt', {}, L('지금 접속 중', 'Connected now')), h('dd', {}, now.toLocaleString(locale), L(h('small', {}, '명'), ''))),
      h('div', {}, h('dt', {}, L('오늘 사용량', 'Today')), h('dd', {}, bytes(today)[0], h('small', {}, bytes(today)[1])))))),
    live(d => { const v = d.servers; return v.on && !v.main_ok && [v.me, v.main, serverName(v.me)]; }, v => v && h('section', { class: 'panel' }, h('header', {},
      h('div', {}, h('h2', {}, L('메인 서버가 꺼져 있습니다', 'The main server is down')), h('p', {}, L(`경로와 차단 목록을 바꾸려면 ${josa(v[2], '을/를')} 메인으로 바꾸세요.`, `To change routes and block lists, make ${v[2]} the main server.`))),
      h('div', { class: 'actions' }, busy(L(`${josa(v[2], '을/를')} 메인으로`, `Make ${v[2]} main`), () => promoteServer(v[0], v[2]), 'primary'))))),
    live(d => d.servers.items.filter(i => i.problem.code).map(({ name, ip, problem }) => ({ name, ip, problem })), items => items.map(serverTrouble)),
    live(d => d.servers.on && [d.servers, d.tunnels.map(t => ({ replicas: t.replicas.map(r => ({ id: r.id, hostname: r.hostname, servers: r.servers })) }))].map((x, i) => i ? x : { items: x.items.map(({ id, name, host, state: st, taking }) => ({ id, name, host, state: st, taking })) }),
      v => v && panel(L('연결 구조', 'How it connects'), null, null, serverGraph(...v))),
    live(d => d.servers, v => panel(L('서버 목록', 'Server list'), null, null, v.on ? serverTable(v)
      : empty(L('서버 한 대를 쓰고 있습니다', 'You are using one server'), !v.available && h('p', { class: 'muted' }, L('서버를 추가하려면 먼저 ', 'To add a server, first connect Cloudflare under '), h('a', { href: '#/domains' }, L('도메인', 'Domains')), L('에서 Cloudflare를 연결하세요.', '.'))))),
    live(d => d.servers.on && [d.servers.mode, d.servers.main_ok], v => v && panel(L('트래픽 방식', 'Traffic'), null,
      h('div', { class: 'seg', role: 'group', 'aria-label': L('트래픽 방식', 'Traffic') }, [['all', L('모두 나눠 받기', 'Share between all')], ['standby', L('한 대만 받고 나머지는 예비', 'One takes all, others stand by')]].map(([key, label]) =>
        h('button', { type: 'button', 'aria-pressed': String(v[0] === key), disabled: !v[1], onclick: () => v[0] !== key && act('/api/servers/mode', { mode: key }, L('트래픽 방식을 바꿨습니다', 'Traffic setting changed')) }, label))))),
  ];
}

function serverFix(i) {  // 문제와 고치는 방법
  const ips = i.problem.ips.join(', ') || i.ip;
  return i.problem.code === 'token_refused'
    ? [L(`${i.name}에서 Cloudflare 토큰이 거절됩니다`, `Cloudflare refuses the token from ${i.name}`),
      L(`Cloudflare에서 토큰을 편집해 클라이언트 IP 주소 필터링에 ${ips}를 추가하세요. 고치면 자동으로 다시 시도합니다.`, `Edit the token at Cloudflare and add ${ips} under Client IP Address Filtering. It is retried automatically.`)]
    : [L(`${i.name}의 TCP 443에 연결할 수 없습니다`, `TCP 443 on ${i.name} cannot be reached`),
      L('서버 업체의 방화벽에서 TCP 443을 여세요. 열려 있다면 그 서버의 /etc/tunneler/domains.log에서 인증서 오류를 확인하세요.', 'Open TCP 443 in your provider’s firewall. If it is open, look for certificate errors in /etc/tunneler/domains.log on that server.')];
}
function serverTrouble(i) {
  const [title, fix] = serverFix(i);
  return h('section', { class: 'panel' }, h('header', {}, h('div', {}, h('h2', {}, title), h('p', {}, fix)),
    i.problem.code === 'token_refused' && h('div', { class: 'actions' }, h('a', { class: 'btn', href: 'https://dash.cloudflare.com/profile/api-tokens', target: '_blank', rel: 'noopener' }, L('Cloudflare 열기', 'Open Cloudflare')))));
}

function serverTable(v) {
  return table([{ label: L('이름', 'Name') }, { label: L('상태', 'Status') }, { label: L('트래픽', 'Traffic') }, { label: L('접속 중', 'Connected'), end: true, num: true }, { label: L('오늘 사용량', 'Today'), end: true, num: true }, { label: L('버전', 'Version') }, { label: '', end: true }],
    v.items.map(i => ({ cells: [
      h('div', {}, h('b', {}, i.name), i.id === v.main && [' ', h('span', { class: 'tag' }, L('메인', 'Main'))], h('div', { class: 'muted small mono' }, i.host)),
      h('span', { class: 'tag ' + SERVER_STATE[i.state][0] }, SERVER_STATE[i.state][1]),
      serverTraffic(i, v.mode), people(i.now), size(i.today), i.version ? versionText(i.version) : h('span', { class: 'muted' }, '-'),
      v.main_ok && menu([
        i.state === 'waiting' && [L('설치 명령', 'Install command'), () => serverCommand(i.id)],
        i.state !== 'waiting' && i.id !== v.main && [L('연결 확인', 'Check'), () => serverDialog(i.id)],
        i.state !== 'waiting' && (i.serving ? [L('트래픽 그만 받기', 'Stop taking traffic'), () => stopServer(i)] : [L('트래픽 받기 시작', 'Start taking traffic'), () => i.id === v.main ? act(`/api/servers/${i.id}/serve`, { on: true }, L('트래픽을 받기 시작했습니다', 'Now taking traffic')) : serverDialog(i.id)]),
        i.state === 'ok' && i.id !== v.main && [L('메인으로 바꾸기', 'Make main'), () => makeMain(i)],
        [L('이름 바꾸기', 'Rename'), () => renameServer(i)],
        i.id !== v.main && [L('삭제', 'Remove'), () => removeServer(i), true]]),
    ] })));
}

function renameServer(i) {
  const name = h('input', { value: i.name, maxlength: 40, required: true });
  formDialog(L('서버 이름 바꾸기', 'Rename server'), field(L('이름', 'Name'), name), L('저장', 'Save'), () => api(`/api/servers/${i.id}/name`, { name: name.value }));
  name.select();
}
async function stopServer(i) {
  if (await confirmDialog(L(`${josa(i.name, '으로/로')} 방문자를 그만 보낼까요?`, `Stop sending visitors to ${i.name}?`), L('새 방문자는 다른 서버로 들어갑니다. 이미 열린 연결은 그대로입니다.', 'New visitors go to the other servers. Open connections stay.'), L('그만 받기', 'Stop'))) await act(`/api/servers/${i.id}/serve`, { on: false }, L('더 이상 새 방문자를 받지 않습니다', 'No longer taking new visitors'));
}
async function removeServer(i) {
  if (await confirmDialog(L(`${josa(i.name, '을/를')} 삭제할까요?`, `Remove ${i.name}?`), L('이 서버로 들어온 연결이 끊기고, 그 서버에 복사된 설정과 토큰이 지워집니다.', 'Its connections are closed, and the settings and tokens copied to it are erased.'), L('삭제', 'Remove'))) await act(`/api/servers/${i.id}`, undefined, L('서버를 삭제했습니다', 'Server removed'), 'DELETE');
}
async function makeMain(i) {
  if (await confirmDialog(L(`${josa(i.name, '을/를')} 메인으로 바꿀까요?`, `Make ${i.name} the main server?`), L('설정을 이 서버에 저장하고 다른 서버로 복사합니다. 방문자의 연결은 끊기지 않습니다.', 'Settings are kept there and copied to the other servers. Visitors stay connected.'), L('메인으로', 'Make main'), false)) await promoteServer(i.id, i.name);
}
const promoteServer = (id, name) => act(`/api/servers/${id}/promote`, {}, L(`${josa(name, '이/가')} 메인 서버입니다`, `${name} is the main server now`));

function addServer() {
  const { suggestion } = state.snap.servers, parent = suggestion.slice(suggestion.indexOf('.') + 1);
  const name = h('input', { value: suggestion.split('.')[0].replaceAll('-', ' '), maxlength: 40, required: true });
  const host = h('input', { value: suggestion, placeholder: 'tunnel-2.' + parent, required: true, spellcheck: 'false', autocapitalize: 'none' });
  formDialog(L('서버 추가', 'Add server'), h('div', { class: 'row tops' }, field(L('이름', 'Name'), name), field(L('서버 주소', 'Server address'), host)), L('다음', 'Next'), async () => {
    const made = await api('/api/servers', { name: name.value, host: host.value });
    if (made.ok) setTimeout(() => serverDialog(made.id, made.code));
    return made;
  }, true);
  name.select();
}
async function serverCommand(id) {
  const made = await act(`/api/servers/${id}/code`, {});
  if (made.ok) serverDialog(id, made.code);
}

const CHECKS = {
  link: L('서버 연결', 'Server connection'), sync: L('설정 복사', 'Settings copied'), web: L('웹 포트 80, 443', 'Web ports 80, 443'),
  tcp: L('TCP 포트', 'TCP ports'), udp: L('UDP 포트', 'UDP ports'), clients: L('컴퓨터 연결', 'Computers'),
};
function serverDialog(id, code) {
  const list = h('ul', { class: 'checks', role: 'status' }), command = code && `sudo bash -c "$(curl -fsSL https://rhkr8521.github.io/Tunneler/install.sh)" -- server --join ${code}`;
  let items = [], ports = {}, running = false;
  const item = () => state.snap.servers.items.find(i => i.id === id);
  const hint = {
    web: L('방문자가 들어올 수 없습니다. 서버 업체의 방화벽에서 여세요.', 'Visitors cannot get in. Open them in your provider’s firewall.'),
    tcp: L('TCP 경로를 쓰려면 서버 업체의 방화벽에서 여세요.', 'To use TCP routes, open them in your provider’s firewall.'),
    udp: L('UDP 경로를 쓰려면 서버 업체의 방화벽에서 여세요.', 'To use UDP routes, open them in your provider’s firewall.'),
    clients: L('연결되지 않은 컴퓨터의 클라이언트를 최신 버전으로 업데이트하세요.', 'Update the client on the computers that are missing.'),
  };
  const draw = () => {
    const found = Object.fromEntries(items.map(i => [i.key, i]));
    list.replaceChildren(...Object.keys(CHECKS).map(key => {
      const c = found[key], waiting = !c || (key === 'link' && !c.ok), trouble = key === 'link' && item()?.problem.code && serverFix(item())[1];
      const label = key === 'clients' && c ? L(`컴퓨터 ${c.want}대 중 ${c.have}대 연결`, `${c.have} of ${c.want} computers connected`) : [CHECKS[key], ports[key]].filter(Boolean).join(' ');
      return h('li', {}, h('span', {}, label, c && !c.ok && !waiting && hint[key] && h('span', { class: 'muted small' }, hint[key]), trouble && h('span', { class: 'muted small' }, trouble)),
        trouble && !c?.ok ? h('span', { class: 'tag bad' }, L('연결 안 됨', 'Not connected')) : waiting ? h('span', { class: 'muted small' }, L('기다리는 중', 'Waiting')) : h('span', { class: 'tag ' + (c.ok ? 'ok' : 'bad') }, c.ok ? L('확인됨', 'OK') : key === 'clients' ? L('일부 연결 안 됨', 'Some missing') : key === 'sync' ? L('복사 중', 'Copying') : L('막혀 있음', 'Blocked')));
    }));
    start.disabled = !['link', 'sync', 'web'].every(key => found[key]?.ok) || !!item()?.serving;
  };
  const check = async () => {
    if (running) return;
    running = true;
    const r = await api(`/api/servers/${id}/check`);
    running = false;
    if (r.ok) { ({ items, ports } = r); draw(); }
  };
  const start = busy(L('트래픽 받기 시작', 'Start taking traffic'), async () => {
    const missing = items.find(i => i.key === 'clients' && !i.ok);
    if (missing && !await confirmDialog(L('연결되지 않은 컴퓨터가 있습니다', 'Some computers are not connected'), L(`컴퓨터 ${missing.want - missing.have}대가 이 서버에 연결되어 있지 않습니다. 이 서버로 들어온 방문자는 그 컴퓨터의 서비스를 열 수 없습니다.`, `${missing.want - missing.have} computers are not connected to this server. Visitors who arrive here cannot open their services.`), L('그래도 시작', 'Start anyway'))) return;
    if ((await act(`/api/servers/${id}/serve`, { on: true }, L('트래픽을 받기 시작했습니다', 'Now taking traffic'))).ok) node.close();
  }, 'primary');
  const node = dialog(item()?.name || L('서버 추가', 'Add server'), h('div', { class: 'stack' },
    command && h('div', { class: 'field' }, L('새 서버에서 실행할 명령', 'Run this on the new server'), h('div', { class: 'command' }, h('pre', {}, command.replace(code, code.slice(0, 12) + '•'.repeat(8))), h('div', { class: 'actions' }, button(L('명령 복사', 'Copy command'), () => copy(command)))),
      h('span', { class: 'hint' }, L('한 시간 안에 한 번만 쓸 수 있습니다. 명령에 접속 정보가 들어 있으니 다른 사람에게 보내지 마세요.', 'Works once, within an hour. It contains a secret, so keep it private.'))),
    list), close => [button(L('닫기', 'Close'), close), button(L('다시 확인', 'Check again'), () => { items = []; draw(); check(); }), !item()?.serving && start].filter(Boolean), true);
  draw(); check();
  const timer = setInterval(() => { if (!items.find(i => i.key === 'clients')?.ok || items.some(i => !i.ok)) check(); }, 4000);
  node.addEventListener('close', () => clearInterval(timer));
}

/* ===== 경로 ===== */
function routesTab(id, get) {
  let search = '';
  const holder = h('div');
  const move = async (ids, from, to) => { ids.splice(to, 0, ids.splice(from, 1)[0]); await act(`/api/managed/${id}/routes/order`, { ids }); };
  const remove = async r => {
    if (await confirmDialog(L('경로를 삭제할까요?', 'Delete this route?'), L(`${routeTarget(r)}${r.path || ''} 주소로 더 이상 접속할 수 없고, 열려 있는 연결이 끊깁니다.`, `${routeTarget(r)}${r.path || ''} stops working and its open connections are closed.`), L('삭제', 'Delete')))
      act(`/api/managed/${id}/routes/${r.id}`, undefined, L('경로를 삭제했습니다', 'Route deleted'), 'DELETE');
  };
  function draw() {
    const all = get(state.snap)?.routes || [], ids = all.map(r => r.id);
    if (!all.length) return holder.replaceChildren(empty(L('아직 경로가 없습니다', 'No routes yet')));
    const rows = all.filter(r => !search || [routeTarget(r), r.path, r.service, r.description].some(x => (x || '').toLowerCase().includes(search)));
    holder.replaceChildren(rows.length ? table([{ label: L('순서', 'Order'), num: true }, { label: L('주소', 'Address') }, { label: L('종류', 'Type') }, { label: L('서비스', 'Service') }, { label: L('설명', 'Description') }, { label: '', end: true }], rows.map(r => {
      const at = ids.indexOf(r.id), address = routeTarget(r), o = r.options || {};
      const extras = [r.access && r.type === 'http' && L('로그인 필요', 'Sign-in required'), o.no_tls_verify && L('인증서 검사 안 함', 'No certificate check'), o.proxy_protocol && L('접속자 IP 전달', 'Passes visitor IP'), o.host_header && `Host: ${o.host_header}`, o.server_name && `SNI: ${o.server_name}`, o.connect_timeout && L(`연결 제한 ${o.connect_timeout}초`, `Connect within ${o.connect_timeout}s`)].filter(Boolean);
      const problem = r.error || r.last_error;
      return { cells: [at + 1,
        h('span', { class: 'mono break' }, r.type === 'http' && !r.hostname.startsWith('*') ? h('a', { href: `${state.snap.https[r.hostname] === 'ok' ? 'https:' : location.protocol}//${address}${location.port && ':' + location.port}`, target: '_blank', rel: 'noopener' }, address) : address, r.path && h('span', { class: 'muted' }, ' ' + r.path), r.type === 'http' && hostNote(r.hostname)),
        KIND[r.type], h('span', { class: 'break' }, h('span', { class: 'mono' }, routeService(r) || h('span', { class: 'muted' }, '-')), extras.length > 0 && [h('br'), h('span', { class: 'muted small' }, extras.join(' · '))],
          problem && [h('br'), h('span', { class: 'problem small' }, serviceError(typeof problem === 'string' ? problem : problem.reason))]),
        r.description || '',
        menu([[L('수정', 'Edit'), () => routeDialog(id, r)], r.type === 'private' ? [L('접속 방법', 'How to connect'), () => privateHelp(r)] : [L('주소 복사', 'Copy address'), () => copy(address)],
          !search && at > 0 && [L('위로', 'Move up'), () => move(ids, at, at - 1)], !search && at < all.length - 1 && [L('아래로', 'Move down'), () => move(ids, at, at + 1)], [L('삭제', 'Delete'), () => remove(r), true]])] };
    })) : empty(L('검색 결과가 없습니다', 'No matches')));
  }
  const box = h('input', { type: 'search', placeholder: L('주소, 서비스, 설명 검색', 'Search address, service, description'), 'aria-label': L('경로 검색', 'Search routes'), style: 'width:17rem', oninput: () => { search = box.value.trim().toLowerCase(); draw(); } });
  const part = { last: '', update() { const now = JSON.stringify([get(state.snap)?.routes, state.snap.https, state.snap.cloudflare.dns]); if (now !== part.last) { part.last = now; draw(); } } };
  parts.push(part);
  part.update();
  return panel(L('경로', 'Routes'), null, [box, button(L('경로 추가', 'Add route'), () => routeDialog(id), 'primary')], holder);
}

function hostNote(host) {  // DNS와 HTTPS 상태. 정상이면 아무것도 보이지 않는다
  const dns = state.snap.cloudflare.dns[host], https = state.snap.https[host];
  const say = (text, kind = 'problem', extra) => [h('br'), h('span', { class: 'small ' + kind }, text, extra && ' ', extra)];
  if (dns?.state === 'conflict') return say(L(`Cloudflare에 이미 다른 레코드가 있습니다 (${dns.detail}).`, `Cloudflare already has another record (${dns.detail}).`), 'problem', button(L('이 서버로 바꾸기', 'Point it here'), () => replaceRecord(host, dns.detail), 'plain small'));
  if (dns?.state === 'failed') return say(REASONS[dns.code] + (dns.code === 'cf_error' ? `: ${dns.detail}` : ''));
  if (dns?.state === 'pending') return say(L('Cloudflare에 DNS를 등록하는 중', 'Adding the DNS record to Cloudflare'), 'muted');
  return {
    pending: () => say(L('HTTPS 인증서를 받는 중', 'Getting an HTTPS certificate'), 'muted'),
    dns: () => say(L('이 도메인이 아직 이 서버를 가리키지 않아 HTTPS를 켜지 못했습니다. 매시간 다시 확인합니다.', 'HTTPS is off because this domain does not point to this server yet. It is checked again every hour.'), 'problem', retryHttps()),
    failed: () => say(dns ? L('인증서를 받지 못했습니다. 잠시 뒤 다시 시도합니다.', 'Could not get a certificate. It will be tried again later.')
      : L('인증서를 받지 못했습니다. 80 포트가 열려 있는지 확인하세요. 잠시 뒤 다시 시도합니다.', 'Could not get a certificate. Check that port 80 is open. It will be tried again later.'), 'problem', retryHttps()),
  }[https]?.();
}
const retryHttps = () => busy(L('지금 다시 시도', 'Try now'), () => act('/api/cloudflare/retry', {}, L('다시 시도합니다', 'Trying again')), 'plain small');
async function replaceRecord(host, detail) {
  if (await confirmDialog(L(`${host} 레코드를 바꿀까요?`, `Replace the record for ${host}?`), L(`지금 ${detail} 레코드를 지우고 이 서버를 가리키게 합니다. 그 주소에서 돌아가던 사이트는 더 이상 열리지 않습니다.`, `This deletes the current record (${detail}) and points the name to this server. Whatever it served until now stops being reachable.`), L('바꾸기', 'Replace')))
    act('/api/cloudflare/replace', { hostname: host }, L('이 서버를 가리키도록 바꿨습니다', 'It now points to this server'));
}

function privateHelp(r) {
  const example = r.network.includes('/') ? r.network.split('/')[0].replace(/\.0$/, '.10') : r.network, line = text => h('div', { class: 'command' }, h('pre', {}, text), h('div', { class: 'actions' }, button(L('복사', 'Copy'), () => copy(text))));
  dialog(L(`${r.network}에 접속하기`, `Connect to ${r.network}`), h('div', { class: 'stack' },
    h('p', {}, L('접속할 컴퓨터(Linux, macOS)에서 실행하세요. 로그인 메뉴에 있는 사용자나 서비스 토큰이 필요합니다.', 'Run these on the computer you connect from (Linux or macOS). You need a user or service token from Sign-in.')),
    h('h3', {}, L('1. 프로그램 설치', '1. Install the program')), line(`curl -fsSL ${location.origin}/install.sh | sudo bash -s -- --no-service`),
    h('h3', {}, L('2. 로그인', '2. Sign in')), line(`tunneler-client access login ${location.origin}`),
    h('h3', {}, L('3. 포트 하나만 연결', '3. Connect one port')), line(`tunneler-client access tcp ${location.origin} ${example}:22 --listen 127.0.0.1:2222`),
    h('p', { class: 'muted small' }, L('이제 127.0.0.1:2222로 접속하면 그 서비스로 연결됩니다.', 'Now 127.0.0.1:2222 on that computer leads to the service.')),
    h('h3', {}, L('또는 네트워크 전체를 프록시로', 'Or the whole network through a proxy')), line(`tunneler-client access socks ${location.origin}`),
    h('p', { class: 'muted small' }, L('브라우저나 앱의 SOCKS5 프록시를 127.0.0.1:1080으로 정하세요. TCP만 지원합니다.', 'Set the SOCKS5 proxy of your browser or app to 127.0.0.1:1080. TCP only.'))), close => button(L('닫기', 'Close'), close, 'primary'), true);
}

function accessPicker(label, choices, chosen = ['*']) {  // '*'는 앞으로 추가할 것까지 모두
  const name = 'pick-' + label, every = h('input', { type: 'radio', name, checked: chosen.includes('*'), onchange: () => draw() }), some = h('input', { type: 'radio', name, checked: !chosen.includes('*'), onchange: () => draw() });
  const boxes = choices.map(([value, text]) => [value, h('input', { type: 'checkbox', checked: chosen.includes(value) }), text]), list = h('div', { class: 'picks' });
  const draw = () => { list.hidden = every.checked; };
  list.append(...(boxes.length ? boxes.map(([, box, text]) => h('label', { class: 'check' }, box, text)) : [h('span', { class: 'muted small' }, L('아직 없습니다. 로그인 메뉴에서 만드세요.', 'None yet. Create them under Sign-in.'))]));
  draw();
  return { node: h('fieldset', { class: 'picker' }, h('legend', {}, label), h('div', { class: 'actions' }, h('label', { class: 'check' }, every, L('모두', 'All')), h('label', { class: 'check' }, some, L('고른 것만', 'Only selected'))), list),
    value: () => every.checked ? ['*'] : boxes.filter(([, box]) => box.checked).map(([value]) => value) };
}

function routeDialog(id, edit) {
  const TYPES = [['http', L('사이트나 웹 앱을 도메인으로 공개합니다.', 'Publish a site or web app on a domain.')], ['tcp', L('SSH, 데이터베이스, 게임 서버 등을 포트로 공개합니다.', 'Publish SSH, a database or a game server on a port.')],
    ['udp', L('DNS, 게임, 음성 등 UDP를 쓰는 서비스입니다.', 'For services that use UDP, such as DNS, games or voice.')], ['private', L('공개하지 않고, 접속 권한이 있는 컴퓨터만 들어갑니다.', 'Not public. Only computers you allow can reach it.')]];
  const o = edit?.options || {}, input = (attrs = {}) => h('input', { spellcheck: 'false', autocapitalize: 'none', autocomplete: 'off', ...attrs });
  let type = edit?.type || 'http';
  const OWN = '', zones = state.snap.cloudflare.zones, domains = [...new Set([...zones, publicHost()])];
  const under = name => domains.filter(d => name === d || name.endsWith('.' + d)).sort((a, b) => b.length - a.length)[0];
  const home = edit?.hostname ? under(edit.hostname) ?? OWN : domains.includes(store.get('domain')) ? store.get('domain') : domains[0];
  const host = input({ value: !edit?.hostname ? '' : home === OWN ? edit.hostname : edit.hostname === home ? '' : edit.hostname.slice(0, -home.length - 1) });
  const domain = h('select', { 'aria-label': L('도메인', 'Domain') }, [...domains, OWN].map(d => h('option', { value: d, selected: d === home }, d || L('직접 입력', 'Enter in full'))));
  const path = input({ value: edit?.path || '', placeholder: '^/api/' });
  const known = /^(https?|unix|unix\+tls|http_status):(?:\/\/)?(.*)$/.exec(edit?.service || '');
  const scheme = h('select', {}, [['http', 'HTTP'], ['https', 'HTTPS'], ['unix', L('Unix 소켓', 'Unix socket')], ['unix+tls', L('Unix 소켓 (TLS)', 'Unix socket (TLS)')], ['http_status', L('상태 코드로 응답', 'Fixed status code')], ['hello_world', SERVICES.hello_world]]
    .map(([v, t]) => h('option', { value: v, selected: v === (edit?.service === 'hello_world' ? 'hello_world' : known?.[1] || 'http') }, t)));
  const service = input({ value: edit?.type === 'http' ? known?.[2] || '' : '' });
  const target = input({ value: ['tcp', 'udp'].includes(edit?.type) ? edit.service : '', placeholder: 'localhost:22' }), port = input({ type: 'number', min: 1, max: 65535, value: edit?.port || '', placeholder: L('자동', 'Automatic') });
  const network = input({ value: edit?.network || '', placeholder: '192.168.0.0/24' }), description = input({ value: edit?.description || '', maxlength: 200, spellcheck: 'true' });
  const noVerify = h('input', { type: 'checkbox', checked: o.no_tls_verify }), hostHeader = input({ value: o.host_header || '', placeholder: L('방문한 주소 그대로', 'Same as visited') }), serverName = input({ value: o.server_name || '' }), proxyProtocol = h('input', { type: 'checkbox', checked: o.proxy_protocol }), timeout = input({ type: 'number', min: 1, max: 300, value: o.connect_timeout || '', placeholder: '30' });
  const a = edit?.access, locked = h('input', { type: 'checkbox', checked: !!a && edit.type === 'http' });
  const people = accessPicker(L('들어갈 수 있는 사용자', 'Allowed users'), state.snap.access.users.map(u => [u.name, u.name]), a?.users), programs = accessPicker(L('들어갈 수 있는 서비스 토큰', 'Allowed service tokens'), state.snap.access.tokens.map(t => [t.id, t.name]), a ? a.tokens : []);
  const bypass = input({ value: a?.bypass.join(', ') || '', placeholder: '203.0.113.0/24' }), hours = input({ type: 'number', min: 1, max: 720, value: a?.hours || 24 });
  const rules = open => h('div', { class: 'stack' }, people.node, programs.node, h('div', { class: 'row' }, field(L('로그인 유지 시간(시간)', 'Stay signed in (hours)'), hours), open && field(L('로그인 없이 들어갈 IP (선택)', 'IPs that skip sign-in (optional)'), bypass)));
  const lockBox = h('div'), drawLock = () => lockBox.replaceChildren(...(locked.checked ? [rules(true)] : []));
  const access = () => ({ users: people.value(), tokens: programs.value(), hours: +hours.value || 24, bypass: bypass.value.split(/[\s,]+/).filter(Boolean) });
  const hostHint = h('span', { class: 'hint' }), serviceField = h('div'), fields = h('div', { class: 'stack' });
  const typed = () => host.value.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/[/:].*$/, '');
  const fullHost = () => { const v = typed(), d = domain.value; return !d || v === d || v.endsWith('.' + d) ? v : v ? `${v}.${d}` : zones.includes(d) ? d : ''; };
  const hint = () => {
    const full = fullHost(), zone = zones.some(z => full === z || full.endsWith('.' + z));
    host.placeholder = domain.value === OWN ? 'app.example.net' : 'app';
    host.required = type === 'http' && !zones.includes(domain.value);
    hostHint.replaceChildren(...(!full ? [L('앞에 붙일 이름을 입력하세요. 예: app', 'Enter the name to put in front, for example app.')]
      : [h('strong', { class: 'break' }, `${zone && !Object.values(state.snap.https).includes('off') ? 'https:' : location.protocol}//${full}`), ' ', zone ? L('DNS와 HTTPS를 자동으로 설정합니다.', 'DNS and HTTPS are set up for you.')
        : full.endsWith('.' + publicHost()) ? '' : L(`이 도메인의 DNS에 ${publicHost()}을 가리키는 CNAME을 추가해야 합니다.`, `Add a CNAME that points to ${publicHost()} in this domain’s DNS.`)]));
  };
  const drawService = () => {
    const kind = scheme.value;
    service.placeholder = { http: 'localhost:8080', https: 'localhost:8443', http_status: '404' }[kind] || '/run/app.sock';
    serviceField.hidden = kind === 'hello_world';
    serviceField.replaceChildren(field({ http_status: L('상태 코드', 'Status code'), unix: L('소켓 경로', 'Socket path'), 'unix+tls': L('소켓 경로', 'Socket path') }[kind] || L('주소와 포트', 'Address and port'), service));
    service.required = kind !== 'hello_world';
  };
  const draw = () => {
    hint(); target.required = type === 'tcp' || type === 'udp'; network.required = type === 'private';
    const [r0, r1] = type === 'udp' ? state.snap.udp_range : state.snap.tcp_range;
    fields.replaceChildren(...{
      http: () => [h('div', { class: 'field' }, h('span', { id: 'host-label' }, L('공개할 주소', 'Public address')), h('div', { class: 'address' }, host, h('span', { class: 'dot' }, '.'), domain), hostHint,
          !zones.length && h('a', { class: 'small', href: '#/domains', onclick: e => e.target.closest('dialog').close() }, L('Cloudflare 도메인 연결하기', 'Connect a Cloudflare domain'))), h('div', { class: 'row tops' }, field(L('서비스 종류', 'Service type'), scheme), serviceField),
        h('label', { class: 'check' }, locked, L('로그인한 사람만 들어올 수 있음', 'Require sign-in')), lockBox,
        h('details', { open: Object.keys(o).length > 0 || !!edit?.path }, h('summary', {}, L('추가 설정', 'More settings')), h('div', { class: 'stack' },
          field(L('경로 (정규식)', 'Path (regular expression)'), path, L('비워 두면 모든 경로에 적용됩니다. 예: ^/api/ 는 /api/로 시작하는 요청만 받습니다.', 'Leave empty to match every path. For example, ^/api/ matches only requests under /api/.')),
          h('label', { class: 'check' }, noVerify, L('서비스의 HTTPS 인증서를 검사하지 않음 (자체 서명 인증서)', 'Skip checking the service’s HTTPS certificate (self-signed)')),
          h('div', { class: 'row' }, field(L('Host 헤더', 'Host header'), hostHeader), field(L('인증서 이름 (SNI)', 'Certificate name (SNI)'), serverName)),
          field(L('연결 제한 시간(초)', 'Connect timeout (seconds)'), timeout)))],
      tcp: () => [field(L('서비스 주소와 포트', 'Service address and port'), target, L('클라이언트를 설치한 컴퓨터에서 본 주소입니다.', 'As seen from the computer running the client.')),
        field(L('공개 포트', 'Public port'), port, L(`비워 두면 ${r0}~${r1}에서 정합니다. 다른 포트는 서버 방화벽에서 직접 열어야 합니다.`, `Leave empty to pick one from ${r0}-${r1}. Other ports must be opened in the server’s firewall.`)),
        type === 'tcp' && h('div', { class: 'field' }, h('label', { class: 'check' }, proxyProtocol, L('접속자 IP를 서비스에 전달 (PROXY protocol)', 'Pass the visitor’s IP to the service (PROXY protocol)')),
          h('span', { class: 'hint' }, L('nginx, HAProxy처럼 PROXY protocol을 켠 서비스에만 쓰세요. SSH처럼 지원하지 않는 서비스에서는 접속이 안 됩니다.', 'Only for services with PROXY protocol turned on, such as nginx or HAProxy. Services without it, such as SSH, will stop working.')))],
      private: () => [field(L('네트워크 또는 호스트명', 'Network or hostname'), network, L('예: 192.168.0.0/24, 10.0.0.5, nas.local', 'For example 192.168.0.0/24, 10.0.0.5 or nas.local')), rules()],
    }[type === 'udp' ? 'tcp' : type]().filter(Boolean), field(L('설명 (선택)', 'Description (optional)'), description));
    target.placeholder = type === 'udp' ? 'localhost:53' : 'localhost:22';
  };
  const kinds = h('div', { class: 'kinds', role: 'radiogroup', 'aria-label': L('경로 종류', 'Route type') }, TYPES.map(([key, note]) => h('label', {}, h('input', { type: 'radio', name: 'route-type', value: key, checked: key === type, onchange: () => { type = key; draw(); } }), h('span', {}, h('strong', {}, KIND[key]), h('span', { class: 'muted small' }, note)))));
  host.setAttribute('aria-labelledby', 'host-label');
  scheme.addEventListener('change', drawService);
  service.addEventListener('input', () => {  // http://localhost:8888처럼 통째로 붙여 넣어도 된다
    const pasted = /^(https?):\/\/(.*?)\/?$/.exec(service.value.trim());
    if (pasted) { scheme.value = pasted[1]; drawService(); service.value = pasted[2]; service.focus(); }
  });
  host.addEventListener('input', hint);
  domain.addEventListener('change', hint);
  locked.addEventListener('change', drawLock);
  drawLock(); drawService(); draw();
  const collect = () => {
    const base = { type, description: description.value };
    if (type === 'private') return { ...base, network: network.value, access: access() };
    if (type !== 'http') return { ...base, service: target.value, port: +port.value || 0, options: type === 'tcp' ? { proxy_protocol: proxyProtocol.checked } : {} };
    const kind = scheme.value, value = service.value.trim();
    return { ...base, hostname: fullHost(), path: path.value.trim(), service: kind === 'hello_world' ? kind : kind.startsWith('http') && kind !== 'http_status' ? `${kind}://${value.replace(/^https?:\/\//, '')}` : `${kind}:${value}`,
      access: locked.checked ? access() : null,
      options: { no_tls_verify: noVerify.checked, host_header: hostHeader.value, server_name: serverName.value, connect_timeout: +timeout.value || 0 } };
  };
  formDialog(edit ? L('경로 수정', 'Edit route') : L('경로 추가', 'Add route'), [!edit && kinds, fields], L('저장', 'Save'), async () => {
    const r = await api(`/api/managed/${id}/routes${edit ? '/' + edit.id : ''}`, collect());
    if (r.ok) {
      if (type === 'http') store.set('domain', domain.value || null);
      toast(L('저장했습니다', 'Saved'));
    }
    return r;
  }, true);
  ({ http: host, private: network }[type] || target).focus();
}

/* ===== 사용량과 접근, 실시간 로그 ===== */
function accessTab(id) {
  return [usagePanel(id), h('div', { class: 'cols even' }, limitPanel(id, id), scheduleEditor({
    title: L('접속 허용 시간', 'Allowed hours'), note: L('비워 두면 전체 정책을 따릅니다.', 'Leave empty to follow the global policy.'),
    read: () => api(`/api/admin/schedule/${id}`).then(r => r.items || []), url: `/api/admin/schedule/${id}`,
  })), countryEditor(id)];
}

const EVENTS = {
  connected: e => L(`${e.replica} 연결됨`, `${e.replica} connected`), disconnected: e => L(`${e.replica} 연결 끊김`, `${e.replica} disconnected`),
  disconnected_by_admin: e => L(`대시보드에서 ${e.replica || '모든 복제본'} 연결을 끊음`, `${e.replica || 'All replicas'} disconnected from the dashboard`),
  token_rotated: () => L('토큰을 교체함', 'Token replaced'), routes_changed: e => L(`경로를 변경함 (${e.count ?? ''}개)`, `Routes changed (${e.count ?? ''})`), warning: e => e.message || '',
};
const stamp = at => `${String(at.getMonth() + 1).padStart(2, '0')}-${String(at.getDate()).padStart(2, '0')} ${at.toLocaleTimeString('en-GB')}`;
function eventsTab(id) {
  let items = [], paused = false, filter = '';
  const box = h('div', { class: 'events', tabindex: 0, 'aria-label': L('실시간 로그', 'Live log') });
  const text = e => e.kind === 'http' ? `${e.method} ${e.host}${e.path} ${e.status}` : ['tcp', 'udp'].includes(e.kind) ? `${e.kind.toUpperCase()} ${e.name || ''} :${e.port}` : EVENTS[e.kind]?.(e) || e.kind;
  const match = e => !filter || [text(e), e.ip, e.error, placeName(e.country), e.country].some(x => (x || '').toLowerCase().includes(filter));
  const line = e => {
    const bad = e.error || e.status >= 500, note = e.error ? serviceError(e.error) : '';
    return h('div', { class: 'event' + (bad ? ' bad' : '') }, h('time', { class: 'muted num' }, stamp(new Date(e.at))),
      h('span', { class: 'what' }, e.kind === 'http' ? String(e.status || '-') : ['tcp', 'udp'].includes(e.kind) ? e.kind.toUpperCase() : L('터널', 'Tunnel')),
      h('span', { class: 'break' }, e.kind === 'http' ? [h('b', {}, e.method), ` ${e.host}${e.path}`] : text(e), note && h('span', { class: 'problem' }, ` ${note}`)),
      h('span', { class: 'muted num' }, e.ms != null && e.kind === 'http' && `${Math.round(e.ms)}ms  `, e.ip && h('span', { class: 'cc', title: placeName(e.country) }, e.country && h('b', {}, e.country), e.ip)));
  };
  const draw = () => {
    const rows = items.filter(match);
    box.replaceChildren(...(rows.length ? rows.map(line).reverse() : [h('p', { class: 'muted' }, filter ? L('일치하는 기록이 없습니다.', 'No matching entries.') : L('아직 기록이 없습니다', 'Nothing yet'))]));
  };
  eventSinks.add((list, reset, more) => {  // more: 다른 서버에 남아 있던 최근 접속
    if (more) {
      const key = e => `${e.server || ''} ${e.t}`, have = new Set(items.map(key));
      items = items.concat(list.filter(e => !have.has(key(e)))).sort((a, b) => a.t - b.t).slice(-400);
    } else items = reset ? list.slice() : items.concat(list).slice(-400);
    if (paused) return;
    if (reset || more || box.firstChild?.nodeName === 'P') return draw();
    for (const e of list) if (match(e)) box.prepend(line(e));
    while (box.childElementCount > 400) box.lastChild.remove();
  });
  const search = h('input', { type: 'search', placeholder: L('주소, IP, 상태 검색', 'Filter by address, IP or status'), 'aria-label': L('검색', 'Filter'), style: 'width:15rem', oninput: () => { filter = search.value.trim().toLowerCase(); draw(); } });
  const hold = button(L('일시 정지', 'Pause'), () => { paused = !paused; hold.textContent = paused ? L('계속 보기', 'Resume') : L('일시 정지', 'Pause'); if (!paused) draw(); });
  draw();
  setTimeout(() => watch(id));
  return panel(L('실시간 로그', 'Live log'), null, [search, hold], box);
}

/* ===== 터널 상세 ===== */
function usagePanel(sub) {
  const PERIODS = [['daily', L('일별', 'Daily')], ['weekly', L('주별', 'Weekly')], ['monthly', L('월별', 'Monthly')]];
  let period = 'daily', asTable = false, data = null;
  const holder = h('div'), seg = h('div', { class: 'seg', role: 'group' });
  const toggle = button('', () => { asTable = !asTable; draw(); }, 'plain');
  function draw() {
    seg.replaceChildren(...PERIODS.map(([key, label]) => h('button', { type: 'button', 'aria-pressed': String(key === period), onclick: () => { period = key; draw(); } }, label)));
    toggle.textContent = asTable ? L('차트로 보기', 'Show chart') : L('표로 보기', 'Show table');
    if (!data) return;
    const rows = data[period];
    if (!rows.length) holder.replaceChildren(empty(L('아직 기록된 사용량이 없습니다', 'No usage recorded yet')));
    else if (asTable) holder.replaceChildren(table([{ label: L('기간', 'Period') }, { label: L('송신', 'Sent'), end: true, num: true }, { label: L('수신', 'Received'), end: true, num: true }, { label: L('합계', 'Total'), end: true, num: true }],
      rows.slice().reverse().map(r => ({ cells: [r.key, size(r.tx), size(r.rx), size(r.total)] }))));
    else holder.replaceChildren(body(usageChart(rows, data.limits[period]), h('div', { style: 'margin-top:.6rem' }, legend())));
  }
  const load = async () => { const r = await api(`/api/stats/usage/all?sub=${encodeURIComponent(sub)}`); if (r.ok) { data = r; draw(); } };
  draw(); load();
  parts.push({ last: findTunnel(sub)?.usage.monthly, at: Date.now(), update() {
    const now = JSON.stringify([findTunnel(sub)?.usage.monthly, findTunnel(sub)?.limits]);
    if (now !== this.last && Date.now() - this.at > 10000) { this.last = now; this.at = Date.now(); load(); }
  } });
  return panel(L('사용량', 'Usage'), null, [toggle, seg], holder);
}

function limitPanel(sub, path) {
  const PERIODS = [['daily', L('하루', 'Per day')], ['weekly', L('한 주', 'Per week')], ['monthly', L('한 달', 'Per month')]];
  const GB = 1e9;
  const inputs = {}, meters = h('div', { class: 'stack' });
  const form = h('form', { class: 'stack', oninput: () => dirty(form), onsubmit: async e => {
    e.preventDefault();
    const limits = Object.fromEntries(PERIODS.map(([k]) => [k, Math.round((parseFloat(inputs[k].value) || 0) * GB)]));
    if ((await act(`/api/admin/limits/${path}`, limits, L('한도를 저장했습니다', 'Limits saved'))).ok) { clean(form); load(); }
  } }, h('div', { class: 'row' }, PERIODS.map(([k, label]) => field(`${label} (GB)`, inputs[k] = h('input', { type: 'number', min: 0, step: 'any', placeholder: L('제한 없음', 'No limit') })))), meters,
  h('div', { class: 'form-foot' }, h('button', { class: 'btn primary', type: 'submit' }, L('저장', 'Save'))));
  async function load() {
    const r = await api(`/api/stats/usage/all?sub=${path}`);
    if (!r.ok) return;
    if (!('dirty' in form.dataset)) for (const [k] of PERIODS) inputs[k].value = r.limits[k] ? +(r.limits[k] / GB).toFixed(3) : '';
    meters.replaceChildren(...PERIODS.filter(([k]) => r.limits[k]).map(([k, label]) => {
      const ratio = r.current[k] / r.limits[k];
      const track = h('div', { class: 'track' }, h('i', { style: `width:${Math.min(100, ratio * 100)}%` }));
      const node = h('div', { class: 'meter', style: `--fill:var(--${ratio >= 1 ? 'danger' : ratio >= .8 ? 'warn' : 'accent'})` },
        h('div', {}, h('span', {}, label), h('span', { class: 'num' }, `${size(r.current[k])} / ${size(r.limits[k])}${ratio >= 1 ? L(' (초과, 차단 중)', ' (exceeded, blocked)') : ''}`)), track);
      return node;
    }));
  }
  load();
  return panel(L('대역폭 한도', 'Bandwidth limits'), L('송신 + 수신', 'Sent + received'), null, body(form));
}

/* ===== 접속자와 차단 목록 ===== */
async function blockIp(ip, sub, name) {
  return await confirmDialog(L(`${ip} 주소를 차단할까요?`, `Block ${ip}?`), (sub ? L(`${name} 터널에 접속할 수 없게 되고, `, `It can no longer use ${name}, and `) : L('어떤 터널에도 접속할 수 없게 되고, ', 'It can no longer use any tunnel, and '))
    + L('열려 있는 연결도 바로 끊깁니다.', 'its open connections are closed right away.'), L('차단', 'Block'))
    && (await act(blockUrl('add', sub), { ips: [ip] }, L(`${ip} 차단함`, `${ip} blocked`))).ok;
}
const blockUrl = (action, sub) => `/api/admin/blocks/${action}${sub ? '/' + sub : ''}`;
const unblockIp = (ip, sub) => act(blockUrl('remove', sub), { ips: [ip] }, L(`${ip} 차단을 해제했습니다`, `${ip} unblocked`));

const visitorPlace = v => v.kind === 'http' ? [v.place, L('웹', 'Web') + (v.sockets ? L(` · 웹소켓 ${v.sockets}`, ` · ${v.sockets} WebSocket`) : '')]
  : v.kind === 'private' ? [v.place, L('비공개 네트워크', 'Private network')] : [`${publicHost()}:${v.place}`, v.kind.toUpperCase()];
const visitorServers = v => (v.servers || []).map(serverName).filter(Boolean).sort();
const visitorMatch = (v, q) => !q || [v.ip, ...visitorServers(v), v.country, placeName(v.country), v.country && v.country !== 'LAN' && countryEnglish(v.country)].some(x => (x || '').toLowerCase().includes(q));

function visitorTable(rows, { name, tools }) {
  const several = state.snap.servers.items.filter(i => i.state !== 'waiting').length > 1 || undefined;
  return table([{ label: 'IP' }, { label: L('국가', 'Country') }, name && { label: L('터널', 'Tunnel') }, { label: L('접속한 곳', 'Connected to') }, several && { label: L('서버', 'Server') }, { label: L('연결', 'Connections'), end: true, num: true }, { label: L('접속 시간', 'Time') }, { label: '', end: true }].filter(Boolean),
    rows.map(v => { const [place, kind] = visitorPlace(v); return { cells: [ipText(v.ip), country(v.country), name && h('a', { href: tunnelUrl(v.tunnel.id, 'visitors'), class: 'break' }, v.tunnel.name),
      h('span', {}, h('span', { class: 'mono break' }, place), ' ', h('span', { class: 'muted small' }, kind)), several && h('span', { class: 'break' }, visitorServers(v).join(', ') || '-'), v.open || v.sockets || '-', ago(v.since), h('span', { class: 'tools' }, tools(v))].filter(x => x !== undefined) }; }));
}

function nowPanel(id) {  // id가 없으면 모든 터널
  const SHORT = innerWidth < 640 ? 3 : 8;
  let search = '', all = !!id;
  const holder = h('div'), more = button('', () => { all = !all; pages.first(); draw(); });
  const pages = paged(rows => visitorTable(rows, { name: id ? undefined : true, tools: v => [id && button(L('기록', 'History'), () => showSessions(id, v.ip), 'plain'), button(L('차단', 'Block'), () => blockIp(v.ip, v.tunnel.id, v.tunnel.name), 'plain danger')] }));
  const read = () => state.snap.tunnels.filter(t => !id || t.id === id).flatMap(t => t.visitors.map(v => ({ ...v, tunnel: { id: t.id, name: t.name } }))).sort((a, b) => b.since.localeCompare(a.since));
  function draw() {
    const list = read(), found = list.filter(v => visitorMatch(v, search)), rows = all ? found : found.slice(0, SHORT);
    const total = state.snap.tunnels.filter(t => !id || t.id === id).reduce((n, t) => n + t.visitor_count, 0);
    more.hidden = !!id || found.length <= SHORT;
    more.textContent = all ? L('줄여 보기', 'Show fewer') : L('모두 보기', 'Show all');
    box.hidden = !list.length;
    holder.replaceChildren(rows.length ? pages.set(rows)
      : empty(search ? L('검색 결과가 없습니다', 'No matches') : L('지금 접속 중인 사람이 없습니다', 'Nobody is connected right now')),
    total > list.length && !search ? h('p', { class: 'muted small pad' }, L('터널마다 최근 500곳까지 표시', 'Up to 500 most recent per tunnel')) : '');
  }
  const box = h('input', { type: 'search', placeholder: L('IP 또는 국가 검색', 'Search IP or country'), 'aria-label': L('IP 또는 국가 검색', 'Search IP or country'), style: 'width:13rem', oninput: () => { search = box.value.trim().toLowerCase(); pages.first(); draw(); } });
  const part = { last: '', update() {
    const now = JSON.stringify(read().map(v => [v, visitorServers(v), ago(v.since)]));
    if (now === part.last) return;
    part.last = now;
    const at = holder.contains(document.activeElement) ? [...holder.querySelectorAll('button, a')].indexOf(document.activeElement) : -1;
    draw();
    if (at >= 0) [...holder.querySelectorAll('button, a')][at]?.focus();
  } };
  parts.push(part);
  part.update();
  return h('section', { class: 'panel' }, h('header', {}, h('h2', {}, h('i', { class: 'live-dot' }), L('지금 접속 중', 'Connected now')), h('div', { class: 'actions' }, box, more)), holder);
}

async function showSessions(id, ip, days = 30) {
  const r = await api(`/api/admin/clients/${id}/sessions?ip=${encodeURIComponent(ip)}&days=${days}`);
  if (!r.ok) return toast(explain(r), true);
  dialog(L(`${ip}의 접속 기록`, `Connections from ${ip}`), h('div', { class: 'list' }, r.sessions.length ? table(
    [{ label: L('시작', 'Started') }, { label: L('종료', 'Ended') }, { label: L('포트', 'Port') }],
    r.sessions.map(x => ({ cells: [when(x.start), x.end ? when(x.end) : L('연결 중', 'Open'), h('span', { class: 'mono' }, `${x.mapping} ${x.remote_port}/${x.proto}`)] })))
    : empty(L('TCP/UDP 접속 기록이 없습니다', 'No TCP or UDP connections'))), close => button(L('닫기', 'Close'), close), true);
}

function historyPanel(id, get, onTotal) {
  let page = 1, search = '', days = 30, timer;
  const holder = h('div', { class: 'paged' });
  async function load() {
    const r = await api(`/api/admin/clients/${id}/history?days=${days}&page=${page}&search=${encodeURIComponent(search)}`);
    if (!r.ok) return;
    page = r.page;
    if (!search) onTotal(r.total);
    const toggle = async x => { if (await (x.blocked ? unblockIp(x.ip, id) : blockIp(x.ip, id, get(state.snap).name))) load(); };
    holder.replaceChildren(...[r.items.length ? table([{ label: 'IP' }, { label: L('국가', 'Country') }, { label: L('날짜', 'Date') }, { label: L('처음', 'First') }, { label: L('마지막', 'Last') }, { label: L('접속 수', 'Visits'), end: true, num: true }, { label: '', end: true }],
      r.items.map(x => ({ cells: [ipText(x.ip), country(x.country), x.date, x.first_seen, x.last_seen, x.count >= 200 ? '200+' : x.count,
        h('span', { class: 'tools' }, button(L('기록', 'History'), () => showSessions(id, x.ip, days), 'plain'), x.blocked ? button(L('차단 해제', 'Unblock'), () => toggle(x), 'plain') : button(L('차단', 'Block'), () => toggle(x), 'plain danger'))] })))
      : empty(search ? L('검색 결과가 없습니다', 'No matches') : L('접속 기록이 없습니다', 'No visitors yet')),
    pageFoot(page, r.pages, n => { page = n; return load(); })].filter(Boolean));
  }
  const range = h('select', { 'aria-label': L('기간', 'Period'), style: 'width:auto', onchange: () => { days = +range.value; page = 1; load(); } }, [[1, L('오늘', 'Today')], [7, L('최근 7일', 'Last 7 days')], [30, L('최근 30일', 'Last 30 days')], [90, L('최근 90일', 'Last 90 days')]].map(([v, t]) => h('option', { value: v, selected: v === days }, t)));
  const box = h('input', { type: 'search', placeholder: L('IP 검색', 'Search IP'), 'aria-label': L('IP 검색', 'Search IP'), style: 'width:11rem', oninput: () => { clearTimeout(timer); timer = setTimeout(() => { search = box.value.trim(); page = 1; load(); }, 250); } });
  load();
  parts.push({ last: JSON.stringify(get(state.snap)?.visitors), at: Date.now(), update() {  // 새 방문자가 오면 다시 읽는다
    const now = JSON.stringify(get(state.snap)?.visitors);
    if (now === this.last || Date.now() - this.at < 8000 || holder.contains(document.activeElement)) return;
    this.last = now; this.at = Date.now(); load();
  } });
  return h('section', { class: 'panel' }, h('header', {}, h('h2', {}, L('접속 기록', 'History')), h('div', { class: 'actions' }, range, box)), holder);
}

function blockList(sub) {  // 차단 추가 양식과 목록. sub가 없으면 모든 터널에 적용된다
  const ip = h('input', { 'aria-label': L('차단할 IP 또는 대역', 'IP address or range to block'), placeholder: L('차단할 IP 또는 대역 (예: 203.0.113.7)', 'IP or range to block, for example 203.0.113.7'), spellcheck: 'false', autocapitalize: 'none' });
  const note = h('input', { 'aria-label': L('메모', 'Note'), placeholder: L('메모 (선택)', 'Note (optional)'), maxlength: 200 });
  const added = r => L(`${r.count}개를 차단했습니다`, `${r.count} blocked`) + (r.blocks_me ? L('. 지금 내 IP도 포함되어 있습니다.', '. This includes your own address.') : '');
  const add = (ips, text) => api(blockUrl('add', sub), { ips, note: text });
  const form = h('form', { class: 'adder', onsubmit: async e => {
    e.preventDefault();
    if (!lines(ip.value).length) return ip.focus();
    const r = await add(lines(ip.value), note.value);
    if (!r.ok) return toast(explain(r), true);
    toast(added(r), r.blocks_me); ip.value = note.value = ''; ip.focus();
  } }, ip, note, button(L('여러 개 붙여넣기', 'Paste a list'), () => {
    const area = h('textarea', { spellcheck: 'false', placeholder: '203.0.113.7\n198.51.100.0/24', required: true }), text = h('input', { maxlength: 200 });
    formDialog(L('여러 IP 차단', 'Block several addresses'), [field(L('IP 또는 대역', 'Addresses or ranges'), area, L('한 줄에 하나씩', 'One per line')), field(L('메모 (선택)', 'Note (optional)'), text)], L('차단 추가', 'Block'), async () => {
      const r = await add(lines(area.value), text.value);
      if (r.ok) toast(added(r), r.blocks_me);
      return r;
    });
    area.focus();
  }), h('button', { class: 'btn primary', type: 'submit' }, L('차단 추가', 'Block')));
  const edit = b => {
    const text = h('input', { value: b.note, maxlength: 200 });
    formDialog(L(`${b.ip} 메모`, `Note for ${b.ip}`), field(L('메모', 'Note'), text), L('저장', 'Save'), () => api(blockUrl('note', sub), { ips: [b.ip], note: text.value }));
    text.focus();
  };
  let page = 1, search = '', timer;
  const holder = h('div', { class: 'paged' });
  const find = h('input', { type: 'search', placeholder: L('IP 또는 메모 검색', 'Search IP or note'), 'aria-label': L('IP 또는 메모 검색', 'Search IP or note'), oninput: () => { clearTimeout(timer); timer = setTimeout(() => { search = find.value.trim(); page = 1; load(); }, 250); } });
  const searchRow = h('div', { class: 'list-search', hidden: true }, find);
  async function load() {
    const r = await api(`/api/admin/blocks${sub ? '/' + sub : ''}?page=${page}&search=${encodeURIComponent(search)}`);
    if (!r.ok) return;
    page = r.page;
    if (!search) searchRow.hidden = r.pages < 2;
    holder.replaceChildren(...[draw(r.items), pageFoot(page, r.pages, n => { page = n; return load(); })].filter(Boolean));
  }
  const draw = items => (items.length ? table([{ label: 'IP' }, { label: L('국가', 'Country') }, { label: L('메모', 'Note') }, { label: L('차단한 날', 'Blocked on') }, { label: '', end: true }],
    items.map(b => ({ cells: [ipText(b.ip), country(b.country), b.note ? h('span', { class: 'break' }, b.note) : h('span', { class: 'muted' }, '-'), h('span', { title: b.at && when(b.at) }, b.at ? day(b.at) : '-'),
      h('span', { class: 'tools' }, button(L('메모', 'Note'), () => edit(b), 'plain'), button(L('차단 해제', 'Unblock'), () => unblockIp(b.ip, sub), 'plain'))] }))) : empty(search ? L('검색 결과가 없습니다', 'No matches') : L('차단한 IP가 없습니다', 'No addresses are blocked')));
  const part = { last: null, update() { if (state.snap.blocks_rev !== part.last) { part.last = state.snap.blocks_rev; load(); } } };
  parts.push(part);
  part.update();
  return [form, h('div', {}, searchRow, holder)];
}

function visitorsTab(id, get, section) {
  const count = h('i');
  const total = n => { count.textContent = n.toLocaleString(locale); };
  const SECTIONS = [['', L('지금 접속 중', 'Connected now'), live(d => get(d)?.visitor_count, n => h('i', {}, n ?? 0))], ['history', L('접속 기록', 'History'), count], ['blocked', L('차단 목록', 'Blocked'), live(d => get(d)?.blocked, n => h('i', {}, n ?? 0))]];
  if (section !== 'history') api(`/api/admin/clients/${id}/history?days=30&page=1`).then(r => r.ok && total(r.total));
  const content = { history: () => historyPanel(id, get, total), blocked: () => {
    const [form, list] = blockList(id);
    return h('section', { class: 'panel' }, h('div', { class: 'pad' }, form), list, live(d => d.blocked, n => n > 0 && h('div', { class: 'waiting' }, h('span', {}, L(`모든 터널에서 차단한 IP ${n}개도 이 터널에 적용됩니다.`, `${n} blocked on all tunnels also ${n === 1 ? 'applies' : 'apply'} here.`)), h('a', { class: 'btn plain', href: '#/access' }, L('접근 정책에서 보기', 'See Access')))));
  } }[section] || (() => nowPanel(id));
  return [h('nav', { class: 'subtabs', 'aria-label': L('접속자', 'Visitors') }, SECTIONS.map(([key, label, n]) => h('a', { href: tunnelUrl(id, 'visitors' + (key && '/' + key)), 'aria-current': key === section && 'page' }, label, n))), content()];
}

/* ===== 접속 시간 편집기 ===== */
const DAYS = [['mon', L('월', 'Mon')], ['tue', L('화', 'Tue')], ['wed', L('수', 'Wed')], ['thu', L('목', 'Thu')], ['fri', L('금', 'Fri')], ['sat', L('토', 'Sat')], ['sun', L('일', 'Sun')]];
const KEYS = DAYS.map(d => d[0]);
function parseDays(spec) {
  const out = new Set();
  for (const part of spec === 'all' ? ['mon-sun'] : String(spec).split(',')) {
    const [a, b = a] = part.trim().split('-').map(x => KEYS.indexOf(x));
    if (a < 0 || b < 0) return new Set(KEYS);
    for (let i = a; ; i = (i + 1) % 7) { out.add(KEYS[i]); if (i === b) break; }
  }
  return out;
}
function scheduleEditor({ title, note, read, url, wrap = panel }) {
  let rules = [];
  const list = h('div'), foot = h('div', { class: 'form-foot' });
  const root = body(list, foot);
  function draw() {
    list.replaceChildren(...(rules.length ? rules.map((r, i) => h('div', { class: 'rule' },
      h('div', { class: 'days', role: 'group', 'aria-label': L('요일', 'Days') }, DAYS.map(([key, label]) => h('button', { type: 'button', 'aria-pressed': String(r.days.has(key)), onclick: () => { r.days.has(key) ? r.days.delete(key) : r.days.add(key); dirty(root); draw(); } }, label))),
      h('div', { class: 'time' }, h('input', { type: 'time', value: r.start, 'aria-label': L('시작', 'From'), oninput: e => { r.start = e.target.value; dirty(root); hint(); } }), '~',
        h('input', { type: 'time', value: r.end, 'aria-label': L('끝', 'To'), oninput: e => { r.end = e.target.value; dirty(root); hint(); } }), r.hint = h('span', { class: 'muted small' })),
      button(L('삭제', 'Remove'), () => { rules.splice(i, 1); dirty(root); draw(); }, 'plain danger'))) : [empty(L('시간 제한 없음', 'No time limit'))]));
    hint();
    foot.replaceChildren(button(L('시간대 추가', 'Add hours'), () => { rules.push({ days: new Set(KEYS.slice(0, 5)), start: '09:00', end: '18:00' }); dirty(root); draw(); }),
      busy(L('저장', 'Save'), save, 'primary'));
  }
  const hint = () => rules.forEach(r => { r.hint.textContent = r.start && r.end && r.start > r.end ? L('다음 날까지', 'next day') : ''; });
  async function save() {
    if (rules.some(r => !r.days.size || !r.start || !r.end)) return toast(REASONS.bad_schedule, true);
    const items = rules.map(r => ({ days: r.days.size === 7 ? 'all' : KEYS.filter(k => r.days.has(k)).join(','), start: r.start, end: r.end }));
    if ((await act(url, { items }, L('접속 시간을 저장했습니다', 'Allowed hours saved'))).ok) clean(root);
  }
  Promise.resolve(read()).then(items => { rules = items.map(i => ({ days: parseDays(i.days), start: i.start.padStart(5, '0'), end: i.end.padStart(5, '0') })); draw(); });
  return wrap(title, note, null, root);
}

/* ===== 국가 ===== */
const ruleText = rule => {
  if (!rule || !['deny', 'allow'].includes(rule.mode)) return L('제한 없음', 'no restriction');
  const names = rule.countries.slice(0, 5).map(countryName).join(', '), more = rule.countries.length - 5;
  const all = names + (more > 0 ? L(` 외 ${more}곳`, ` and ${more} more`) : '');
  return rule.mode === 'deny' ? L(`${all} 차단`, `${all} blocked`) : L(`${all}만 허용`, `only ${all} allowed`);
};
function countryEditor(sub, wrap = panel) {  // sub가 없으면 모든 터널에 적용되는 설정
  const read = d => (sub ? findTunnel(sub, d)?.country_rule : d.country_rule.mode && d.country_rule) || { mode: sub ? 'inherit' : 'off', countries: [] };
  const MODES = [sub && ['inherit', L('전체 설정 따르기', 'Use the global setting')], ['off', L('제한 없음', 'No restriction')],
    ['deny', L('고른 국가 차단', 'Block selected')], ['allow', L('고른 국가만 허용', 'Allow only selected')]].filter(Boolean);
  let mode = 'off', chosen = new Set(), items = [];
  const radios = MODES.map(([value, label]) => [value, h('input', { type: 'radio', name: 'country-mode', onchange: () => { mode = value; draw(); } }), label]);
  const chips = h('div', { class: 'chips' }), list = h('div', { class: 'countries', role: 'group', 'aria-label': L('국가', 'Countries') }), note = h('p', { class: 'muted small' });
  const search = h('input', { type: 'search', placeholder: L('국가 검색', 'Search countries'), 'aria-label': L('국가 검색', 'Search countries'), oninput: e => { e.stopPropagation(); filter(); }, onkeydown: e => { if (e.key === 'Enter') e.preventDefault(); } });
  const none = h('p', { class: 'muted small centered', hidden: true }, L('검색 결과가 없습니다', 'No matches'));
  const area = h('div', { class: 'stack' }, chips, search, list, none);
  const filter = () => { const q = search.value.trim().toLowerCase(); items.forEach(i => { i.row.hidden = !!q && !i.words.includes(q); }); none.hidden = !items.length || items.some(i => !i.row.hidden); };
  const pick = (code, on) => { on ? chosen.add(code) : chosen.delete(code); dirty(form); draw(); };
  function draw() {
    const on = mode === 'deny' || mode === 'allow';
    radios.forEach(([value, input]) => { input.checked = value === mode; });
    area.hidden = !on;
    items.forEach(i => { i.box.checked = chosen.has(i.code); });
    chips.replaceChildren(...[...chosen].sort((a, b) => countryName(a).localeCompare(countryName(b), locale)).map(code =>
      h('button', { type: 'button', class: 'chip', 'aria-label': L(`${countryName(code)} 빼기`, `Remove ${countryName(code)}`), onclick: () => pick(code, false) }, countryName(code), h('span', { 'aria-hidden': 'true' }, '×'))));
    const geo = state.snap.geo;
    note.textContent = mode === 'inherit' ? L('지금 전체 설정: ', 'Global setting: ') + ruleText(state.snap.country_rule)
      : !on ? '' : [mode === 'allow' && L('국가를 알 수 없는 주소도 막습니다.', 'Addresses with no known country are blocked too.'),
        geo.ready && L(`국가 데이터: ${new Date(geo.updated_at * 1000).toLocaleDateString(locale)} 기준`, `Country data from ${new Date(geo.updated_at * 1000).toLocaleDateString(locale)}`) + (geo.error ? L(' (새로 받지 못함)', ' (could not be refreshed)') : '')].filter(Boolean).join(' ');
  }
  const form = h('form', { class: 'stack', oninput: () => dirty(form), onsubmit: async e => {
    e.preventDefault();
    const on = mode === 'deny' || mode === 'allow';
    if (on && !chosen.size) return toast(REASONS.no_country, true);
    save.disabled = true;
    const r = await api('/api/admin/countries' + (sub ? '/' + sub : ''), { mode, countries: on ? [...chosen] : [] });
    save.disabled = false;
    if (!r.ok) return toast(explain(r), true);
    clean(form);
    toast(r.blocks_me ? L(`저장했습니다. 지금 내 IP(${state.me})도 터널에 접속할 수 없습니다.`, `Saved. Your own address (${state.me}) can no longer reach the tunnel either.`) : L('국가 설정을 저장했습니다', 'Country setting saved'), r.blocks_me);
  } });
  const save = h('button', { class: 'btn primary', type: 'submit' }, L('저장', 'Save'));
  form.append(h('div', { class: 'modes', role: 'radiogroup', 'aria-label': L('국가별 접속 제한', 'Country restrictions') }, radios.map(([, input, label]) => h('label', { class: 'check' }, input, label))), area, note, h('div', { class: 'form-foot' }, save));
  parts.push({ last: null, update() {
    const rule = read(state.snap), now = JSON.stringify([rule, state.snap.country_rule, state.snap.geo]);
    if (now === this.last || 'dirty' in form.dataset) return;
    this.last = now; mode = rule.mode; chosen = new Set(rule.countries); draw();
  } });
  parts.at(-1).update();
  api('/api/admin/countries').then(r => {
    if (!r.ok) return;
    items = r.codes.map(code => { const box = h('input', { type: 'checkbox', onchange: () => pick(code, box.checked) }), name = countryName(code); return { code, box, name, words: `${name} ${countryEnglish(code)} ${code}`.toLowerCase(), row: h('label', { class: 'check' }, box, name) }; })
      .sort((a, b) => a.name.localeCompare(b.name, locale));
    list.replaceChildren(...items.map(i => i.row));
    filter(); draw();
  });
  return wrap(L('국가별 접속 제한', 'Country restrictions'), null, null, body(form));
}

/* ===== TURN ===== */
function turnPage() {
  const test = h('div');
  const status = t => t.running ? ['ok', L('실행 중', 'Running')] : t.enabled ? ['bad', L('멈춤', 'Stopped')] : ['', L('꺼짐', 'Off')];
  const fact = (label, value) => [h('dt', {}, label), h('dd', {}, value)];
  const why = { not_installed: L('coturn이 설치되어 있지 않습니다. 서버에서 실행하세요.', 'coturn is not installed. Run this on the server.'), port_unavailable: L('중계 프로그램이 포트를 열지 못했습니다.', 'The relay could not open its port.') };
  const command = text => h('div', { class: 'command' }, h('pre', {}, text), h('div', { class: 'actions' }, button(L('복사', 'Copy'), () => copy(text))));
  const addKey = () => {
    const name = h('input', { required: true, maxlength: 64, placeholder: L('예: 화상 통화 앱', 'Example: video call app') });
    formDialog(L('TURN 키 만들기', 'Create TURN key'), field(L('키 이름', 'Key name'), name), L('만들기', 'Create'), async () => {
      const r = await api('/api/turn/keys', { name: name.value });
      if (r.ok) setTimeout(() => showKey(r));
      return r;
    });
    name.focus();
  };
  const showKey = r => dialog(L('키를 만들었습니다', 'Key created'), h('div', { class: 'stack' },
    h('p', {}, L('API 토큰은 지금만 볼 수 있습니다. 앱 서버에 저장하세요. 브라우저나 앱 안에 넣으면 안 됩니다.', 'This is the only time the API token is shown. Store it on your app server, never in a browser or app.')),
    field(L('키 ID', 'Key ID'), h('pre', { class: 'break' }, r.id)), field(L('API 토큰', 'API token'), h('pre', { class: 'break' }, r.token)),
    h('p', { class: 'muted small' }, L('호출 예시', 'Example call')), command(example(r.id, r.token))),
  close => button(L('저장했습니다', 'I saved it'), close, 'primary'), true);
  return [
    h('div', { class: 'head' }, h('div', {}, h('div', { class: 'title' }, h('h1', {}, L('TURN 서버', 'TURN server')), live(d => status(d.turn), ([tone, label]) => h('span', { class: 'tag ' + tone }, label))))),
    live(d => [d.turn.enabled, d.turn.running, d.turn.error, d.turn.conflict], ([enabled, running, error, conflict]) => !running && panel(enabled ? L('TURN 서버가 멈춰 있습니다', 'The TURN server is stopped') : L('TURN 서버 켜기', 'Turn on the TURN server'),
      enabled ? error === 'port_in_use' ? L(`다른 프로그램이 ${conflict} 포트를 쓰고 있습니다. 서버에서 실행하면 빈 포트로 바꿉니다.`, `Another program is using ${conflict}. Run this on the server to switch to a free port.`) : why[error] || error : L('서버에서 실행하세요.', 'Run this on the server.'), null, body(command('sudo tunneler-server turn enable')))),
    live(d => { const t = d.turn; return t.running && [t.host, t.port, t.tls_port, t.relay, t.external_ip, t.private_only, t.sessions, t.others]; }, v => v && panel(L('접속 정보', 'Connection details'), null, button(L('이 브라우저에서 시험', 'Test from this browser'), () => turnTest(test)), body(
      v[5] && h('p', { class: 'note warn', style: 'margin-bottom:1rem' }, L(`이 서버의 공인 IP를 알 수 없어 인터넷에서는 중계되지 않을 수 있습니다(지금 주소 ${v[4]}). 서버에서 sudo tunneler-server turn enable --external-ip 공인IP 를 실행하세요.`, `The public IP of this server is unknown, so relaying may not work over the internet (current address ${v[4]}). Run sudo tunneler-server turn enable --external-ip YOUR_IP on the server.`)),
      h('dl', { class: 'details' }, fact(L('주소', 'Address'), h('span', { class: 'mono' }, v[0])), fact(L('UDP, TCP 포트', 'UDP and TCP port'), v[1]), fact(L('TLS 포트', 'TLS port'), v[2] || h('span', { class: 'muted' }, L('인증서가 없어 꺼져 있습니다. 서버에서 sudo tunneler-server turn enable 을 다시 실행하면 연결합니다.', 'Off, because there is no certificate. Run sudo tunneler-server turn enable on the server again to connect it.'))),
        fact(L('중계 포트', 'Relay ports'), `UDP ${v[3].join('-')}`), fact(L('지금 열린 중계', 'Open relays'), v[6]),
        v[7].map(o => fact(o.name, o.host ? h('span', { class: 'mono' }, o.host) : h('span', { class: 'muted' }, L('꺼져 있습니다. 그 서버에서 sudo tunneler-server turn enable 을 실행하면 함께 씁니다.', 'Off. Run sudo tunneler-server turn enable on that server to share the load.'))))), test))),
    live(d => [d.turn.keys, d.turn.running], ([keys, running]) => keys.length || running ? panel(L('키', 'Keys'), null, running && button(L('키 만들기', 'Create key'), addKey, 'primary'), keys.length ? table([{ label: L('이름', 'Name') }, { label: L('키 ID', 'Key ID') }, { label: L('열린 중계', 'Open relays'), end: true, num: true }, { label: L('마지막 사용', 'Last used') }, { label: '', end: true }],
      keys.map(k => ({ attrs: { class: 'link', onclick: e => { if (!e.target.closest('a, button')) location.hash = '#/turn/' + k.id; } }, cells: [h('a', { href: '#/turn/' + k.id }, k.name), h('span', { class: 'mono break' }, k.id), k.sessions, k.last_used ? when(k.last_used * 1000) : h('span', { class: 'muted' }, L('사용한 적 없음', 'Never')),
        menu([[L('ID 복사', 'Copy ID'), () => copy(k.id)], [L('호출 예시', 'Example call'), () => dialog(L('호출 예시', 'Example call'), command(example(k.id)), close => button(L('닫기', 'Close'), close), true)], [L('삭제', 'Delete'), () => deleteTurnKey(k), true]])] }))) : empty(L('아직 키가 없습니다', 'No keys yet'))) : null),
    live(d => d.turn.enabled, on => on && turnLimits()),
  ];
}
const example = (id, token = L('API_토큰', 'API_TOKEN')) => `curl ${location.origin}/v1/turn/keys/${id}/credentials/generate-ice-servers \\
  -H "Authorization: Bearer ${token}" -H "Content-Type: application/json" \\
  -d '{"ttl": 86400, "customIdentifier": "user-1"}'`;
async function deleteTurnKey(k) {
  if (await confirmDialog(L(`${k.name} 키를 삭제할까요?`, `Delete ${k.name}?`), L('이 키로 발급한 인증이 모두 폐기되고, 열려 있는 중계도 바로 끊깁니다.', 'Every credential issued with it is revoked and open relays are closed right away.'), L('삭제', 'Delete')))
    if ((await act('/api/turn/keys/' + k.id, undefined, L('키를 삭제했습니다', 'Key deleted'), 'DELETE')).ok) location.hash = '#/turn';
}

function turnLimits() {
  const now = state.snap.turn.limits, quota = h('input', { type: 'number', min: 0, max: 1000, value: now.user_quota || '', placeholder: L('제한 없음', 'No limit') }), speed = h('input', { type: 'number', min: 0, max: 10000, value: now.max_mbps || '', placeholder: L('제한 없음', 'No limit') });
  const form = h('form', { class: 'stack', oninput: () => dirty(form), onsubmit: async e => {
    e.preventDefault();
    if (state.snap.turn.sessions && !await confirmDialog(L('제한을 바꿀까요?', 'Change the limits?'), L('TURN 서버가 다시 시작되어 지금 열린 중계가 끊깁니다.', 'The TURN server restarts, which drops the relays open now.'), L('저장', 'Save'))) return;
    if ((await act('/api/turn/limits', { user_quota: +quota.value || 0, max_mbps: +speed.value || 0 }, L('제한을 저장했습니다', 'Limits saved'))).ok) clean(form);
  } }, h('div', { class: 'row' }, field(L('인증 하나당 동시 중계 수', 'Relays per credential'), quota), field(L('중계 하나당 속도 (Mbps)', 'Speed per relay (Mbps)'), speed)), h('div', { class: 'form-foot' }, h('button', { class: 'btn primary', type: 'submit' }, L('저장', 'Save'))));
  return panel(L('사용 제한', 'Limits'), null, null, body(form));
}

const urlHost = url => url.match(/^turns?:(.*):\d+\?/)[1];
function blockedPorts(failed) {  // 연결하지 못한 주소마다 열어야 할 포트. failed는 모두 같은 서버의 주소다
  const other = state.snap.turn.others.find(o => o.host === urlHost(failed[0].url)), relay = (other || state.snap.turn).relay.join('-');
  const ports = failed.map(x => `${x.url.startsWith('turns:') || x.url.endsWith('tcp') ? 'TCP' : 'UDP'} ${x.url.match(/:(\d+)\?/)[1]}`).join(', ');
  if (state.snap.turn.others.some(o => o.host)) return L(`${urlHost(failed[0].url)}에 연결하지 못한 포트: ${ports}. 그 서버와 서버 업체의 방화벽에서 이 포트와 UDP ${relay}를 허용하세요.`,
    `Could not reach ${ports} on ${urlHost(failed[0].url)}. Allow it, and UDP ${relay}, in the firewalls of that server and its provider.`);
  return L(`연결하지 못한 포트: ${ports}. 서버와 서버 업체의 방화벽에서 이 포트와 UDP ${relay}를 허용하세요.`,
    `Could not reach ${ports}. Allow it, and UDP ${relay}, in the firewalls of the server and its provider.`);
}
async function turnTest(holder) {  // 1분짜리 인증으로 중계 주소를 실제로 받아 본다
  const r = await api('/api/turn/test', {});
  if (!r.ok) return toast(explain(r), true);
  const relay = r.iceServers[1], results = relay.urls.map(url => ({ url, state: null }));
  const draw = () => holder.replaceChildren(h('div', { class: 'test-results', role: 'status' }, [ results.map(x => h('div', {}, h('span', { class: 'mono' }, x.url), x.state === null ? h('span', { class: 'muted' }, L('확인 중…', 'Checking…')) : h('span', { class: 'tag ' + (x.state ? 'ok' : 'bad') }, x.state ? L(`${x.state}ms 만에 연결`, `Connected in ${x.state}ms`) : L('연결 안 됨', 'Failed'))))], [...new Set(results.map(x => urlHost(x.url)))].map(host => results.filter(x => x.state === 0 && urlHost(x.url) === host)).filter(f => f.length).map(f => h('p', { class: 'note warn' }, blockedPorts(f))),
    r.missing.map(host => h('p', { class: 'note warn' }, L(`${host} 서버와 연결하지 못해 그 서버는 시험하지 못했습니다.`, `Could not reach the server ${host}, so it was not tested.`)))));
  draw();
  await Promise.all(results.map(async x => {
    const started = performance.now(), peer = new RTCPeerConnection({ iceTransportPolicy: 'relay', iceServers: [{ ...relay, urls: [x.url] }] });
    x.state = await new Promise(done => {
      peer.onicecandidate = e => { if (e.candidate?.candidate.includes(' relay ')) done(Math.max(1, Math.round(performance.now() - started))); };
      setTimeout(() => done(0), 8000);
      peer.createDataChannel('test');
      peer.createOffer().then(o => peer.setLocalDescription(o)).catch(() => done(0));
    });
    peer.close();
    draw();
  }));
}

function turnKeyPage(id) {
  const get = d => d.turn.keys.find(k => k.id === id), holder = h('div');
  const load = async () => {
    const r = await api(`/api/turn/keys/${id}/credentials`);
    if (!r.ok) return;
    holder.replaceChildren(r.items.length ? table([{ label: L('사용자 구분값', 'Custom identifier') }, { label: L('사용자 이름', 'Username') }, { label: L('열린 중계', 'Open relays'), end: true, num: true }, { label: L('발급', 'Issued') }, { label: L('만료', 'Expires') }, { label: '', end: true }],
      r.items.map(c => ({ cells: [c.custom_id || h('span', { class: 'muted' }, '-'), h('span', { class: 'mono' }, mask(c.username)), c.sessions, when(c.created * 1000), when(c.expires * 1000),
        button(L('폐기', 'Revoke'), async () => { if (await confirmDialog(L('이 인증을 폐기할까요?', 'Revoke this credential?'), L('열려 있는 중계도 바로 끊깁니다.', 'Its open relays are closed right away.'), L('폐기', 'Revoke'))) { await act(`/api/turn/keys/${id}/credentials/${c.username}/revoke`, {}, L('폐기했습니다', 'Revoked')); load(); } }, 'plain danger')] }))) : empty(L('유효한 인증이 없습니다', 'No valid credentials')));
  };
  load();
  parts.push({ last: '', update() { const now = JSON.stringify(get(state.snap)); if (now !== this.last) { this.last = now; load(); } } });
  return [h('div', { class: 'head' }, h('div', {}, h('a', { class: 'back', href: '#/turn' }, L('← TURN 서버', '← TURN server')), live(d => get(d)?.name, name => h('h1', { class: 'break' }, name || L('삭제된 키입니다', 'This key was deleted'))), h('p', { class: 'mono' }, id)),
    live(d => !!get(d), on => on && button(L('키 삭제', 'Delete key'), () => deleteTurnKey(get(state.snap)), 'danger'))),
  usagePanel('turn:' + id), panel(L('발급한 인증', 'Issued credentials'), null, null, holder)];
}

/* ===== 로그인 사용자와 서비스 토큰 ===== */
const TOKEN_PAGE = 'https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=%5B%7B%22key%22%3A%22dns%22%2C%22type%22%3A%22edit%22%7D%5D&accountId=%2A&zoneId=all&name=Tunneler';
function domainsPage() {
  const connectForm = () => {
    const token = h('input', { type: 'password', required: true, autocomplete: 'off', spellcheck: 'false' });
    return { token, fields: [h('ol', { class: 'steps' },
      h('li', {}, h('a', { href: TOKEN_PAGE, target: '_blank', rel: 'noopener' }, L('Cloudflare에서 토큰 만들기', 'Create a token at Cloudflare')), L('를 열고 로그인합니다.', ' and sign in.')),
      h('li', {}, L('권한이 영역 · DNS · 편집인지 확인합니다. 일부 도메인만 쓰려면 영역 리소스에서 고릅니다.', 'Check that the permission is Zone · DNS · Edit. To allow only some domains, choose them under Zone Resources.')),
      h('li', {}, L('만든 토큰을 복사해 아래에 붙여 넣습니다.', 'Copy the token and paste it below.'))), field(L('API 토큰', 'API token'), token)] };
  };
  const send = token => api('/api/cloudflare/connect', { token: token.value });
  const connected = L('Cloudflare를 연결했습니다', 'Cloudflare is connected');
  const replaceToken = () => {
    const form = connectForm();
    formDialog(L('토큰 바꾸기', 'Replace the token'), form.fields, L('바꾸기', 'Replace'), async () => { const r = await send(form.token); if (r.ok) toast(connected); return r; }, true);
    form.token.focus();
  };
  const disconnect = async () => {
    if (await confirmDialog(L('Cloudflare 연결을 해제할까요?', 'Disconnect Cloudflare?'), L('저장한 토큰을 지웁니다. 이미 만든 DNS 레코드는 남아 있어 지금 주소는 계속 열립니다. 인증서는 만료되면 주소마다 따로 받고, *.로 시작하는 주소는 그때부터 HTTPS를 쓸 수 없습니다.', 'This deletes the stored token. Existing DNS records stay, so your addresses keep working. When the certificates expire, each address gets its own, and addresses starting with *. lose HTTPS.'), L('연결 해제', 'Disconnect')))
      act('/api/cloudflare/disconnect', {}, L('연결을 해제했습니다', 'Disconnected'));
  };
  const hosts = d => d.tunnels.flatMap(t => t.routes.filter(r => r.type === 'http').map(r => [r.hostname, t.id, t.name]));
  const inZone = (host, zone) => host === zone || host.endsWith('.' + zone);
  return [h('div', { class: 'head' }, h('div', {}, h('h1', {}, L('도메인', 'Domains')))),
    live(d => [d.cloudflare.connected, d.cloudflare.zones, d.cloudflare.proxied, d.cloudflare.error, hosts(d), Object.values(d.https).includes('off')], ([on, zones, proxied, error, list, off]) => {
      if (!on) {
        const form = connectForm(), problem = h('p', { class: 'form-error', role: 'alert', hidden: true }), submit = h('button', { class: 'btn primary', type: 'submit' }, L('연결', 'Connect'));
        return panel(L('Cloudflare 연결', 'Connect Cloudflare'), null, null, body(h('form', { class: 'stack', onsubmit: async e => {
          e.preventDefault(); submit.disabled = true;
          const r = await send(form.token);
          submit.disabled = false; problem.hidden = r.ok;
          if (r.ok) { document.activeElement.blur(); toast(connected); } else problem.textContent = explain(r);
        } }, form.fields, problem, h('div', { class: 'form-foot' }, submit))));
      }
      const proxy = h('input', { type: 'checkbox', checked: proxied, onchange: async () => { if (!(await act('/api/cloudflare/proxied', { on: proxy.checked }, L('저장했습니다', 'Saved'))).ok) proxy.checked = proxied; } });
      return [error && h('p', { class: 'note warn' }, REASONS[error] || error),
        off && h('p', { class: 'note warn' }, L('이 서버는 HTTPS를 켜지 않고 설치되어 인증서를 받지 못합니다. 서버에서 sudo tunneler-server setup을 실행해 HTTPS를 켜세요.', 'This server was installed without HTTPS, so it cannot get certificates. Run sudo tunneler-server setup on it to turn HTTPS on.')),
        panel(L('연결된 도메인', 'Connected domains'), null, [button(L('토큰 바꾸기', 'Replace token'), replaceToken), button(L('연결 해제', 'Disconnect'), disconnect, 'danger')],
          table([{ label: L('도메인', 'Domain') }, { label: L('사용 중인 주소', 'Addresses in use') }], zones.map(z => {
            const used = list.filter(([host]) => inZone(host, z) && !zones.some(other => other.length > z.length && inZone(host, other)));
            return { cells: [h('strong', { class: 'break' }, z), used.length ? h('span', { class: 'routes' }, used.map(([host, id]) => h('a', { class: 'mono', href: tunnelUrl(id, 'routes') }, host))) : h('span', { class: 'muted' }, L('없음', 'None'))] };
          }))),
        panel(L('Cloudflare 프록시', 'Cloudflare proxy'), L('방문자가 Cloudflare를 거쳐 들어와 이 서버의 IP가 가려집니다. 파일은 한 번에 100MB까지만 올릴 수 있습니다(무료 요금제).', 'Visitors come through Cloudflare, which hides this server’s IP address. Uploads are limited to 100 MB each on the free plan.'), null,
          body(h('div', { class: 'stack' }, h('label', { class: 'check' }, proxy, L('웹 주소에 프록시 사용', 'Use the proxy for web addresses')), h('p', { class: 'muted small' }, L('켠다면 Cloudflare의 SSL/TLS 설정을 전체(엄격)로 정하세요. a.b.example.com처럼 두 단계 아래 이름에는 적용되지 않습니다.', 'If you turn this on, set SSL/TLS to Full (strict) at Cloudflare. It does not apply to names two levels down, such as a.b.example.com.')))))];
    })];
}

function usersPage() {
  const secret = () => h('input', { type: 'password', required: true, minlength: 8, maxlength: 200, autocomplete: 'new-password' });
  const addUser = () => {
    const name = h('input', { required: true, maxlength: 64, spellcheck: 'false', autocapitalize: 'none', autocomplete: 'off' }), password = secret();
    formDialog(L('사용자 추가', 'Add user'), [field(L('아이디', 'Username'), name, L('이메일 주소를 써도 됩니다.', 'An email address works too.')), field(L('비밀번호', 'Password'), password, L('8자 이상', 'At least 8 characters'))], L('추가', 'Add'), () => api('/api/access/users', { name: name.value, password: password.value }));
    name.focus();
  };
  const change = u => {
    const password = secret();
    formDialog(L(`${u.name} 비밀번호 바꾸기`, `Change the password of ${u.name}`), field(L('새 비밀번호', 'New password'), password, L('지금 로그인된 곳에서는 모두 로그아웃됩니다.', 'This signs them out everywhere.')), L('바꾸기', 'Change'), async () => {
      const r = await api(`/api/access/users/${encodeURIComponent(u.name)}/password`, { password: password.value });
      if (r.ok) toast(L('비밀번호를 바꿨습니다', 'Password changed'));
      return r;
    });
    password.focus();
  };
  const removeUser = async u => { if (await confirmDialog(L(`${u.name} 사용자를 삭제할까요?`, `Delete ${u.name}?`), L('바로 로그아웃되고 다시 들어올 수 없습니다.', 'They are signed out right away and cannot get back in.'), L('삭제', 'Delete'))) act(`/api/access/users/${encodeURIComponent(u.name)}`, undefined, L('사용자를 삭제했습니다', 'User deleted'), 'DELETE'); };
  const addToken = () => {
    const name = h('input', { required: true, maxlength: 64, placeholder: L('예: 배포 서버', 'Example: deploy server') });
    formDialog(L('서비스 토큰 만들기', 'Create service token'), field(L('이름', 'Name'), name), L('만들기', 'Create'), async () => {
      const r = await api('/api/access/tokens', { name: name.value });
      if (r.ok) setTimeout(() => dialog(L('토큰을 만들었습니다', 'Token created'), h('div', { class: 'stack' }, h('p', {}, L('비밀 값은 지금만 볼 수 있습니다. 프로그램이 요청할 때마다 아래 두 헤더를 함께 보내세요.', 'The secret is shown only now. Send both headers with every request your program makes.')),
        h('pre', { class: 'break' }, `X-Tunneler-Client-Id: ${r.id}\nX-Tunneler-Client-Secret: ${r.secret}`)), close => [button(L('복사', 'Copy'), () => copy(`X-Tunneler-Client-Id: ${r.id}\nX-Tunneler-Client-Secret: ${r.secret}`)), button(L('저장했습니다', 'I saved it'), close, 'primary')], true));
      return r;
    });
    name.focus();
  };
  const removeToken = async t => { if (await confirmDialog(L(`${t.name} 토큰을 삭제할까요?`, `Delete ${t.name}?`), L('이 토큰을 쓰는 프로그램은 바로 접속할 수 없게 됩니다.', 'Programs using it lose access right away.'), L('삭제', 'Delete'))) act('/api/access/tokens/' + t.id, undefined, L('토큰을 삭제했습니다', 'Token deleted'), 'DELETE'); };
  const last = at => at ? when(at * 1000) : h('span', { class: 'muted' }, L('없음', 'Never'));
  return [h('div', { class: 'head' }, h('div', {}, h('h1', {}, L('로그인', 'Sign-in')))),
    live(d => d.access.users, users => panel(L('사용자', 'Users'), null, button(L('사용자 추가', 'Add user'), addUser, 'primary'), users.length ? table([{ label: L('아이디', 'Username') }, { label: L('추가한 날', 'Added') }, { label: L('마지막 로그인', 'Last sign-in') }, { label: '', end: true }],
      users.map(u => ({ cells: [h('strong', { class: 'break' }, u.name), when(u.created_at * 1000), last(u.last_login), menu([[L('비밀번호 바꾸기', 'Change password'), () => change(u)], [L('삭제', 'Delete'), () => removeUser(u), true]])] }))) : empty(L('아직 사용자가 없습니다', 'No users yet')))),
    live(d => d.access.tokens, tokens => panel(L('서비스 토큰', 'Service tokens'), null, button(L('토큰 만들기', 'Create token'), addToken), tokens.length ? table([{ label: L('이름', 'Name') }, { label: 'ID' }, { label: L('마지막 사용', 'Last used') }, { label: '', end: true }],
      tokens.map(t => ({ cells: [h('strong', {}, t.name), h('span', { class: 'mono break' }, t.id), last(t.last_used), button(L('삭제', 'Delete'), () => removeToken(t), 'plain danger')] }))) : empty(L('아직 토큰이 없습니다', 'No tokens yet'))))];
}

/* ===== 통계 ===== */
function statsPage(section) {
  const turn = section === 'turn', keys = state.snap.turn.keys, list = turn ? keys : state.snap.tunnels;
  let days = 30, only = '', view = null, asked = 0;
  const num = n => n.toLocaleString(locale), ips = n => L(`${num(n)}개`, num(n)), visits = n => L(`${num(n)}회`, num(n));
  const seg = h('div', { class: 'seg', role: 'group', 'aria-label': L('기간', 'Period') }), out = h('div', { class: 'stats' });
  const say = text => new Date(text + 'T00:00:00Z').toLocaleDateString(locale, { month: KO ? 'long' : 'short', day: 'numeric', timeZone: 'UTC' });
  const lastSeen = at => { const [day, time] = at.split(' '), ago = Math.round((new Date(view.today) - new Date(day)) / 864e5);
    return ago > 1 ? say(day) : `${ago ? L('어제', 'Yesterday') : L('오늘', 'Today')} ${time.slice(0, 5)}`; };
  function change(key) {
    const before = view.previous[key], now = view.total[key];
    if (!before) return null;
    const p = Math.round((now / before - 1) * 100);
    return h('small', {}, p ? L(`이전 ${days}일보다 ${num(Math.abs(p))}% ${p > 0 ? '많음' : '적음'}`, `${num(Math.abs(p))}% ${p > 0 ? 'more' : 'less'} than the previous ${days} days`) : L(`이전 ${days}일과 같음`, `Same as the previous ${days} days`));
  }
  const open = turn && live(d => (only ? d.turn.keys.find(k => k.id === only) : d.turn)?.sessions || 0, n => L(`${num(n)}개`, num(n)));
  const figure = (label, key, text) => h('div', {}, h('dt', {}, label), h('dd', {}, text(view.total[key]), change(key)));
  function ranks(items, rest) {  // 여섯 줄이 넘으면 나머지는 하나로 모은다
    const rows = items.length > 6 ? [...items.slice(0, 5), rest(items.slice(5))] : items, most = Math.max(...rows.map(r => r.value));
    return h('ul', { class: 'ranks' }, rows.map(r => h('li', {}, h('span', { class: 'break' }, r.name), h('span', { class: 'bar', 'aria-hidden': 'true' }, h('i', { style: `width:${r.value / most * 100}%` })), h('span', { class: 'num' }, r.text))));
  }
  const sum = (list, key) => list.reduce((n, x) => n + x[key], 0), card = (title, note, wide, ...rest) => h('section', { class: 'panel' + (wide ? ' wide' : '') }, h('header', {}, h('h2', {}, title), note), ...rest);
  function draw() {
    const v = view, usage = card(L('날짜별 사용량', 'Usage per day'), legend(), true, body(usageChart(v.days.map(d => ({ key: say(d.date), tx: d.tx, rx: d.rx, total: d.tx + d.rx })), 0, { label: L('날짜별 사용량', 'Usage per day') })));
    const shares = (title, deleted, wide) => only ? [] : [card(title, null, wide, v.by.length ? ranks(v.by.map(x => ({ name: list.find(t => t.id === x.id)?.name || deleted, value: x.total, text: size(x.total) })), more => ({ name: L(`그 밖의 ${more.length}개`, `${more.length} more`), value: sum(more, 'value'), text: size(sum(more, 'value')) })) : empty(L('아직 기록된 사용량이 없습니다', 'No usage recorded yet')))];
    const name = id => findTunnel(id)?.name || L('삭제된 터널', 'Deleted tunnel'), none = () => empty(L('접속 기록이 없습니다', 'No visitors'));
    const reload = async done => { if (await done) load(); };
    seg.replaceChildren(...[7, 30, 90].filter(n => n === 7 || n <= v.keep_days).map(n => h('button', { type: 'button', 'aria-pressed': String(n === days), onclick: async () => { days = n; await load(); seg.querySelector('[aria-pressed="true"]').focus(); } }, L(`${n}일`, `${n} days`))));
    const traffic = [figure(L('송신', 'Sent'), 'tx', size), figure(L('수신', 'Received'), 'rx', size)];
    if (turn) return out.replaceChildren(h('section', { class: 'panel wide' }, h('dl', { class: 'figures flat' }, traffic, h('div', {}, h('dt', {}, L('하루 평균', 'Daily average')), h('dd', {}, size(v.average))), h('div', {}, h('dt', {}, L('지금 열린 중계', 'Open relays')), h('dd', {}, open)))),
      usage, ...shares(L('키별 사용량', 'Usage by key'), L('삭제된 키', 'Deleted key'), true));
    const since = v.hours_since && v.hours_since > v.days[0].date;
    out.replaceChildren(
      h('section', { class: 'panel wide' }, h('dl', { class: 'figures flat' }, figure(L('접속한 IP', 'Addresses'), 'ips', ips), figure(L('접속 횟수', 'Visits'), 'visits', visits), traffic)),
      card(L('날짜별 접속 IP', 'Addresses per day'), null, true, body(usageChart(v.days.map(d => ({ key: say(d.date), tx: d.ips, rx: 0, total: d.ips })), 0, { count: n => L(`IP ${num(n)}개`, `${num(n)} addresses`), label: L('날짜별 접속 IP 수', 'Addresses per day') }))),
      usage,
      card(L('국가별 접속 IP', 'Addresses by country'), null, !!only, v.countries.length ? ranks(v.countries.map(c => ({ name: country(c.country), value: c.ips, text: ips(c.ips) })), more => ({ name: L(`그 밖의 ${more.length}개국`, `${more.length} more`), value: sum(more, 'value'), text: ips(sum(more, 'value')) })) : none()),
      ...shares(L('터널별 사용량', 'Usage by tunnel'), L('삭제된 터널', 'Deleted tunnel')),
      card(L('시간대별 접속', 'Visits by hour'), since && h('span', { class: 'muted' }, L(`${say(v.hours_since)}부터`, `Since ${say(v.hours_since)}`)), true, body(usageChart(v.hours.map((n, i) => ({ key: L(`${i}시`, `${i}:00`), tx: n, rx: 0, total: n })), 0, { count: n => L(`접속 ${num(n)}회`, `${num(n)} visits`), label: L('시간대별 접속 횟수', 'Visits by hour of day'), ticks: [0, 6, 12, 18, 23] }))),
      card(L('자주 온 IP', 'Most frequent addresses'), null, true, v.top.length ? table([{ label: 'IP' }, { label: L('국가', 'Country') }, { label: L('터널', 'Tunnel') }, { label: L('횟수', 'Visits'), end: true, num: true }, { label: L('마지막 접속', 'Last visit') }, { label: '', end: true }],
        v.top.map(x => ({ cells: [ipText(x.ip), country(x.country), findTunnel(x.tunnel) ? h('a', { class: 'break', href: tunnelUrl(x.tunnel, 'visitors') }, name(x.tunnel)) : h('span', { class: 'muted' }, name(x.tunnel)), num(x.count), lastSeen(x.last),
          findTunnel(x.tunnel) && (x.blocked ? button(L('차단 해제', 'Unblock'), () => reload(unblockIp(x.ip, x.tunnel)), 'plain') : button(L('차단', 'Block'), () => reload(blockIp(x.ip, x.tunnel, name(x.tunnel))), 'plain danger'))] }))) : none()));
  }
  async function load() {
    const mine = ++asked, r = await api(turn ? '/api/admin/stats/turn?' + new URLSearchParams({ days, key: only }) : '/api/admin/stats?' + new URLSearchParams({ days, tunnel: only }));
    if (mine !== asked) return;
    if (!r.ok) return toast(explain(r), true);
    view = r; draw();
  }
  const pick = h('select', { 'aria-label': turn ? L('키', 'Key') : L('터널', 'Tunnel'), onchange: () => { only = pick.value; if (turn) parts.find(p => p.host === open)?.update(); load(); } }, h('option', { value: '' }, turn ? L('모든 키', 'All keys') : L('모든 터널', 'All tunnels')), list.map(t => h('option', { value: t.id }, t.name)));
  load();
  parts.push({ at: Date.now(), update() {  // 보고 있는 동안 1분마다 다시 읽는다
    if (Date.now() - this.at < 60000 || document.hidden || out.contains(document.activeElement) || out.querySelector('.tip')) return;
    this.at = Date.now(); load();
  } });
  const tabs = (turn || keys.length > 0 || state.snap.turn.enabled) && h('nav', { class: 'subtabs', 'aria-label': L('통계', 'Statistics') }, [['', L('터널', 'Tunnels')], ['/turn', 'TURN']].map(([path, label]) => h('a', { href: '#/stats' + path, 'aria-current': (path !== '') === turn && 'page' }, label)));
  return [h('div', { class: 'head' }, h('h1', {}, L('통계', 'Statistics'))), tabs, h('div', { class: 'filters' }, pick, seg), out].filter(Boolean);
}

/* ===== 접속 기록 캘린더 ===== */
const CODES = ['LAN', ...[...Array(676).keys()].map(i => String.fromCharCode(65 + Math.floor(i / 26), 65 + i % 26))].filter(c => c === 'LAN' || countryEnglish(c) !== c);
function historyPage() {
  let view = null, month = '', date = '', tunnel = '', search = '', page = 1, timer, asked = 0;
  const grid = h('div', { class: 'month' }), title = h('strong', { role: 'status' }), dayTitle = h('h2'), dayTotal = h('span', { class: 'muted num' }), list = h('div', { class: 'paged' });
  const utc = text => new Date(text + 'T00:00:00Z'), shift = n => { const d = utc(month + '-01'); d.setUTCMonth(d.getUTCMonth() + n); return d.toISOString().slice(0, 7); };
  const say = (text, options) => utc(text).toLocaleDateString(locale, { ...options, timeZone: 'UTC' });
  async function load() {
    const turn = ++asked, q = search.toLowerCase();
    const codes = q ? CODES.filter(c => [c, placeName(c), c !== 'LAN' && countryEnglish(c)].some(x => x && (x === c ? x.toLowerCase() === q : x.toLowerCase().includes(q)))) : [];
    const r = await api('/api/admin/history?' + new URLSearchParams({ month, date, tunnel, search: q, countries: codes, page }));
    if (turn !== asked) return;  // 더 나중에 보낸 요청이 있다
    if (!r.ok) return toast(explain(r), true);
    view = r; ({ month, date, page } = r);
    drawMonth(); drawDay();
  }
  const go = to => { month = to; return load(); };
  const back = button('‹', () => go(shift(-1)), 'plain', { 'aria-label': L('이전 달', 'Previous month') }), next = button('›', () => go(shift(1)), 'plain', { 'aria-label': L('다음 달', 'Next month') });
  function drawMonth() {
    const last = new Date(Date.UTC(+month.slice(0, 4), +month.slice(5), 0)).getUTCDate(), most = Math.max(1, ...Object.values(view.days).map(d => d.ips));
    const focused = grid.contains(document.activeElement) && document.activeElement.dataset.day;
    title.textContent = say(month + '-01', { year: 'numeric', month: 'long' });
    back.disabled = month <= view.oldest.slice(0, 7); next.disabled = month >= view.today.slice(0, 7);
    grid.replaceChildren(...[...Array((utc(month + '-01').getUTCDay() + 6) % 7)].map(() => h('span')), ...[...Array(last).keys()].map(i => {
      const day = `${month}-${String(i + 1).padStart(2, '0')}`, n = view.days[day]?.ips || 0, share = n && Math.round(10 + 75 * n / most);
      const cell = h('button', { type: 'button', 'data-day': day, class: share >= 78 ? 'deep' : share >= 62 ? 'mid' : '', 'aria-pressed': String(day === date), disabled: day > view.today || day < view.oldest,
        'aria-label': `${say(day, { month: 'long', day: 'numeric' })}, ${L(`IP ${n}개`, `${n} addresses`)}`, onclick: () => { date = day; page = 1; load(); } }, h('small', {}, i + 1), h('b', {}, n ? n.toLocaleString(locale) : ''));
      cell.style.setProperty('--share', share + '%');
      return cell;
    }));
    if (focused) grid.querySelector(`[data-day="${focused}"]`)?.focus();
  }
  function drawDay() {
    const { ips, visits } = view.total;
    dayTitle.textContent = say(date, { month: 'long', day: 'numeric', weekday: 'long' });
    dayTotal.textContent = ips ? L(`IP ${ips.toLocaleString(locale)}개, 접속 ${visits.toLocaleString(locale)}회`, `${ips.toLocaleString(locale)} addresses, ${visits.toLocaleString(locale)} visits`) : '';
    const name = id => findTunnel(id)?.name;
    const toggle = async x => { if (await (x.blocked ? unblockIp(x.ip, x.tunnel) : blockIp(x.ip, x.tunnel, name(x.tunnel)))) load(); };
    list.replaceChildren(...[view.items.length ? table([{ label: 'IP' }, { label: L('국가', 'Country') }, { label: L('터널', 'Tunnel') }, { label: L('횟수', 'Visits'), end: true, num: true }, { label: L('처음', 'First'), num: true }, { label: L('마지막', 'Last'), num: true }, { label: '', end: true }],
      view.items.map(x => ({ cells: [ipText(x.ip), country(x.country), name(x.tunnel) ? h('a', { class: 'break', href: tunnelUrl(x.tunnel, 'visitors') }, name(x.tunnel)) : h('span', { class: 'muted' }, L('삭제된 터널', 'Deleted tunnel')), x.count.toLocaleString(locale), x.first_seen.slice(0, 5), x.last_seen.slice(0, 5),
        name(x.tunnel) && (x.blocked ? button(L('차단 해제', 'Unblock'), () => toggle(x), 'plain') : button(L('차단', 'Block'), () => toggle(x), 'plain danger'))] })))
      : empty(search || tunnel ? L('검색 결과가 없습니다', 'No matches') : L('접속 기록이 없습니다', 'No visitors')), pageFoot(page, view.pages, n => { page = n; return load(); })].filter(Boolean));
  }
  const pick = h('select', { 'aria-label': L('터널', 'Tunnel'), onchange: () => { tunnel = pick.value; page = 1; load(); } }, h('option', { value: '' }, L('모든 터널', 'All tunnels')), state.snap.tunnels.map(t => h('option', { value: t.id }, t.name)));
  const box = h('input', { type: 'search', placeholder: L('IP 또는 국가 검색', 'Search IP or country'), 'aria-label': L('IP 또는 국가 검색', 'Search IP or country'), oninput: () => { clearTimeout(timer); timer = setTimeout(() => { search = box.value.trim(); page = 1; load(); }, 250); } });
  load();
  const seen = d => JSON.stringify(d.tunnels.map(t => t.visitors));
  parts.push({ last: seen(state.snap), at: Date.now(), update() {  // 오늘을 보고 있으면 새 방문자가 올 때 다시 읽는다
    if (!view || date !== view.today || Date.now() - this.at < 10000 || list.contains(document.activeElement)) return;
    const now = seen(state.snap);
    if (now !== this.last) { this.last = now; this.at = Date.now(); load(); }
  } });
  return [h('div', { class: 'head' }, h('h1', {}, L('접속 기록', 'History'))), h('div', { class: 'filters' }, pick, box),
    h('div', { class: 'calendar' },
      h('section', { class: 'panel' }, h('header', {}, h('div', { class: 'month-nav' }, back, title, next), button(L('오늘', 'Today'), () => { date = view.today; page = 1; return go(date.slice(0, 7)); })),
        h('div', { class: 'weekdays', 'aria-hidden': 'true' }, DAYS.map(([, label]) => h('span', {}, label))), grid),
      h('section', { class: 'panel' }, h('header', {}, dayTitle, dayTotal), list))];
}

/* ===== 접근 정책 ===== */
const lines = text => text.split(/[\s,]+/).filter(Boolean);
function ruleList({ title, note, read, placeholder, save, wrap = panel }) {
  const area = h('textarea', { placeholder, spellcheck: 'false', 'aria-label': title });
  const form = h('form', { class: 'stack', oninput: () => dirty(form), onsubmit: async e => { e.preventDefault(); if ((await save(lines(area.value))).ok) clean(form); } }, area,
    h('div', { class: 'form-foot' }, h('span', { class: 'muted small left' }, L('한 줄에 하나씩, IP 또는 CIDR', 'One IP or CIDR range per line')), h('button', { class: 'btn primary', type: 'submit' }, L('저장', 'Save'))));
  parts.push({ last: null, update() { const v = read(state.snap).join('\n'); if (v !== this.last && !('dirty' in form.dataset)) { this.last = v; area.value = v; } } });
  parts.at(-1).update();
  return wrap(title, note, null, body(form));
}

function botSection() {
  const list = paged(flags => table([{ label: 'IP' }, { label: L('국가', 'Country') }, { label: L('해제 시각', 'Until') }, { label: '', end: true }],
    flags.map(f => ({ cells: [ipText(f.ip), country(f.country), when(f.until * 1000), button(L('지금 해제', 'Unblock now'), () => act('/api/admin/bot-unblock', { ip: f.ip }, L('차단을 해제했습니다', 'Unblocked')), 'plain')] }))));
  const bot = state.snap.bot_blocking;
  const on = h('input', { type: 'checkbox', checked: bot.enabled }), blank = h('input', { type: 'checkbox', checked: bot.block_empty_ua });
  const words = h('textarea', { spellcheck: 'false', 'aria-label': L('차단할 봇 이름', 'Bot names to block') });
  words.value = bot.rules.join('\n');
  const form = h('form', { class: 'stack', oninput: () => dirty(form), onsubmit: async e => {
    e.preventDefault();
    if ((await act('/api/admin/bot-blocking', { enabled: on.checked, block_empty_ua: blank.checked, rules: words.value.split('\n').map(x => x.trim()).filter(Boolean) }, L('봇 차단 설정을 저장했습니다', 'Bot settings saved'))).ok) clean(form);
  } }, h('label', { class: 'check' }, on, L('봇 차단 사용', 'Block bots')), h('label', { class: 'check' }, blank, L('User-Agent가 없는 HTTP 요청도 차단', 'Also block HTTP requests without a User-Agent')),
  field(L('User-Agent에 이 단어가 있으면 차단', 'Block a User-Agent containing any of these'), words), h('div', { class: 'form-foot' }, h('button', { class: 'btn primary', type: 'submit' }, L('저장', 'Save'))));
  return [flat(L('봇 차단', 'Bot blocking'), null, null, body(form)),
    live(d => d.bot_flags, flags => flags.length > 0 && flat(L('자동으로 차단된 IP', 'Automatically blocked'), null, null, list.set(flags)))];
}

function dashboardSection() {
  const list = paged(items => table([{ label: 'IP' }, { label: L('국가', 'Country') }, { label: L('차단한 때', 'Blocked at') }, { label: '', end: true }],
    items.map(b => ({ cells: [ipText(b.ip), country(b.country), when(b.at), button(L('차단 해제', 'Unblock'), () => act('/api/admin/login-unblock', { ip: b.ip }, L('차단을 해제했습니다', 'Unblocked')), 'plain')] }))));
  return [ruleList({ wrap: flat, title: L('대시보드 허용 IP', 'Dashboard allowlist'), note: L(`비워 두면 어디서나 로그인할 수 있습니다. 지금 내 IP는 ${state.me}입니다.`, `Leave empty to allow sign-in from anywhere. Your address is ${state.me}.`), placeholder: state.me, read: d => d.admin_ip_allow,
    save: async allow => {
      const r = await api('/api/admin/ip-allow', { allow });
      if (r.ok) toast(L('허용 목록을 저장했습니다', 'Allowlist saved'));
      else toast(r.reason === 'would_lock_out' ? L(`지금 내 IP(${r.ip})가 목록에 없어 저장하지 않았습니다. 저장하면 바로 접속이 막힙니다.`, `Not saved: your own address (${r.ip}) is not on the list, so you would be locked out.`) : explain(r), true);
      return r;
    } }),
  live(d => d.login_blocks, items => flat(L('로그인 실패로 차단한 IP', 'Blocked after failed sign-ins'), null, null,
    items.length ? list.set(items) : empty(L('차단한 IP가 없습니다', 'No addresses are blocked')))),
  live(d => d.two_factor, on => flat(L('2차 인증', 'Two-step sign-in'), on ? L('켜져 있습니다. 끄기: sudo tunneler-server 2fa disable', 'On. To turn it off: sudo tunneler-server 2fa disable')
    : L('꺼져 있습니다. 켜기: sudo tunneler-server 2fa enable', 'Off. To turn it on: sudo tunneler-server 2fa enable')))];
}

/* 대시보드 로그인 기록 */
function deviceName(agent) {
  const find = list => (list.find(([, pattern]) => pattern.test(agent)) || [''])[0];
  const browser = find([['Edge', /Edg(e|A|iOS)?\//], ['Samsung Internet', /SamsungBrowser/], ['Opera', /OPR\//], ['Whale', /Whale\//], ['Firefox', /Firefox|FxiOS/], ['Chrome', /Chrome|CriOS/], ['Safari', /Safari/]]);
  const system = find([['iPhone', /iPhone/], ['iPad', /iPad/], ['Android', /Android/], ['Windows', /Windows/], ['macOS', /Macintosh/], ['ChromeOS', /CrOS/], ['Linux', /Linux/]]);
  return [browser, system].filter(Boolean).join(' · ') || agent.slice(0, 40) || '-';
}
function loginsSection() {
  const RESULTS = { ok: [L('성공', 'Signed in'), 'ok'], password: [L('비밀번호 틀림', 'Wrong password'), 'bad'], code: [L('인증 번호 틀림', 'Wrong code'), 'bad'], blocked: [L('5번 틀려 차단', 'Blocked after 5 failures'), 'bad'] };
  const holder = h('div', { class: 'paged' }), seg = h('div', { class: 'seg', role: 'group', 'aria-label': L('결과', 'Result') });
  let page = 1, failed = false;
  async function load() {
    const r = await api(`/api/admin/logins?page=${page}&failed=${+failed}`);
    if (!r.ok) return;
    page = r.page;
    holder.replaceChildren(...[r.items.length ? table([{ label: L('시각', 'Time') }, { label: L('결과', 'Result') }, { label: 'IP' }, { label: L('국가', 'Country') }, { label: L('기기', 'Device') }, { label: '', end: true }],
      r.items.map(x => ({ cells: [h('span', { title: new Date(x.at).toLocaleString(locale) }, when(x.at)), h('span', { class: 'tag ' + RESULTS[x.result]?.[1] }, RESULTS[x.result]?.[0] || x.result), ipText(x.ip), country(x.country), h('span', { title: x.agent }, deviceName(x.agent)),
        x.mine ? h('span', { class: 'tag' }, L('이 브라우저', 'This browser')) : x.active ? h('span', { class: 'tag' }, L('로그인 중', 'Signed in now'))
          : x.result === 'blocked' && x.blocked && button(L('차단 해제', 'Unblock'), async () => { await act('/api/admin/login-unblock', { ip: x.ip }, L('차단을 해제했습니다', 'Unblocked')); load(); }, 'plain')] })))
      : empty(failed ? L('실패한 로그인이 없습니다', 'No failed sign-ins') : L('로그인 기록이 없습니다', 'No sign-ins yet')),
    pageFoot(page, r.pages, n => { page = n; return load(); })].filter(Boolean));
  }
  const draw = () => seg.replaceChildren(...[[false, L('전체', 'All')], [true, L('실패', 'Failed')]].map(([value, label]) =>
    h('button', { type: 'button', 'aria-pressed': String(value === failed), onclick: () => { failed = value; page = 1; draw(); load(); } }, label)));
  draw(); load();
  parts.push({ last: state.snap.logins.rev, update() { if (this.last !== state.snap.logins.rev && !holder.contains(document.activeElement)) { this.last = state.snap.logins.rev; load(); } } });
  return h('section', { class: 'flat' }, h('div', { class: 'flat-head' }, h('h2', {}, L('로그인 기록', 'Sign-in history')), seg), holder);
}

function accessPage(section = '') {
  const countryShort = rule => !['deny', 'allow'].includes(rule.mode) ? L('제한 없음', 'No restriction') : rule.mode === 'deny' ? L(`${rule.countries.length}개국 차단`, `${rule.countries.length} blocked`) : L(`${rule.countries.length}개국만 허용`, `Only ${rule.countries.length} allowed`);
  const join = (...x) => x.filter(Boolean).join(' · ');
  const SECTIONS = {
    '': [L('차단한 IP', 'Blocked addresses'), d => L(`${d.blocked}개`, `${d.blocked}`), () => { const [form, list] = blockList(''); return flat(L('차단한 IP', 'Blocked addresses'), null, null, form, list); }],
    countries: [L('국가별 접속 제한', 'Country restrictions'), d => countryShort(d.country_rule), () => countryEditor('', flat)],
    hours: [L('접속 허용 시간', 'Allowed hours'), d => d.access_schedules.length ? L(`시간대 ${d.access_schedules.length}개`, `${d.access_schedules.length} set`) : L('언제든 접속 가능', 'Any time'),
      () => scheduleEditor({ wrap: flat, title: L('접속 허용 시간', 'Allowed hours'), note: L('서버 시간 기준', 'In server time'), read: () => state.snap.access_schedules, url: '/api/admin/schedule' })],
    bots: [L('봇 차단', 'Bot blocking'), d => join(d.bot_blocking.enabled ? L('사용 중', 'On') : L('꺼짐', 'Off'), d.bot_flags.length && L(`${d.bot_flags.length}개 차단됨`, `${d.bot_flags.length} blocked`)), botSection],
    dashboard: [L('대시보드 허용 IP', 'Dashboard allowlist'), d => join(d.admin_ip_allow.length ? L(`${d.admin_ip_allow.length}개만 허용`, `${d.admin_ip_allow.length} allowed`) : L('어디서나 로그인 가능', 'Sign-in from anywhere'), d.login_blocks.length && L(`${d.login_blocks.length}개 차단됨`, `${d.login_blocks.length} blocked`)), dashboardSection],
    logins: [L('로그인 기록', 'Sign-in history'), d => d.logins.at ? L(`마지막 로그인 ${when(d.logins.at)}`, `Last sign-in ${when(d.logins.at)}`) : L('기록 없음', 'None yet'), loginsSection],
  };
  if (!SECTIONS[section]) section = '';
  return [
    h('div', { class: 'head' }, h('div', {}, h('h1', {}, L('접근 정책', 'Access')))),
    h('div', { class: 'side' }, h('nav', { 'aria-label': L('접근 정책', 'Access') }, Object.entries(SECTIONS).map(([key, [label, short]]) => h('a', { href: '#/access' + (key && '/' + key), 'aria-current': key === section && 'page' }, h('b', {}, label), live(short, text => h('small', {}, text))))),
      h('div', { class: 'side-body' }, SECTIONS[section][2]())),
  ];
}

/* ===== 알림 ===== */
const LEVELS = { bad: [L('심각', 'Critical'), 'bad'], warn: [L('주의', 'Warning'), 'warn'], info: [L('정보', 'Info'), ''] };
const LEVEL_CHOICES = { info: L('모두', 'Everything'), warn: L('주의와 심각', 'Warnings and critical'), bad: L('심각한 것만', 'Critical only') };
const CHANNELS = { slack: L('슬랙', 'Slack'), discord: L('디스코드', 'Discord'), email: L('이메일', 'Email') };
const levelTag = k => h('span', { class: 'tag ' + LEVELS[k][1] }, LEVELS[k][0]);
const inWords = x => x[KO ? 'ko' : 'en'];
const problemTable = rows => table([{ label: L('정도', 'Level') }, { label: L('내용', 'What happened') }, { label: L('시각', 'Time') }, { label: L('상태', 'Status'), end: true }],
  rows.map(p => ({ cells: [levelTag(p.level), h('span', { class: 'alert-text' }, h('a', { href: p.page }, inWords(p).title), inWords(p).body && h('span', { class: 'muted small break' }, inWords(p).body)),
    h('span', { title: new Date(p.at * 1000).toLocaleString(locale) }, when(p.at * 1000)),
    p.took ? h('span', { class: 'tag ok' }, L(`${inWords(p.took)} 만에 해결`, `Resolved in ${inWords(p.took)}`)) : p.ongoing && h('span', { class: 'tag bad' }, Date.now() / 1000 - p.at < 60 ? L('방금 생김', 'Just now') : L(`${ago(p.at * 1000)}째`, `For ${ago(p.at * 1000)}`))] })));

function problemsSection() {
  const open = paged(problemTable), holder = h('div', { class: 'paged' });
  let page = 1;
  async function load() {
    const r = await api(`/api/admin/problems?page=${page}`);
    if (!r.ok) return;
    page = r.page;
    holder.replaceChildren(...[r.items.length ? problemTable(r.items) : empty(L('지난 알림이 없습니다', 'No past alerts')), pageFoot(page, r.pages, n => { page = n; return load(); })].filter(Boolean));
  }
  load();
  parts.push({ last: state.snap.notify.rev, update() { if (this.last !== state.snap.notify.rev && !holder.contains(document.activeElement)) { this.last = state.snap.notify.rev; load(); } } });
  return [live(d => !d.notify.channels.length, none => none && h('div', { class: 'note' }, L('알림을 받을 곳이 없습니다. ', 'There is nowhere to send alerts yet. '), h('a', { href: '#/notice/channels' }, L('받을 곳 추가', 'Add a destination')))),
    flat(L('지금 생긴 문제', 'Open problems'), null, null, live(d => d.notify.open.map(p => [p, ago(p.at * 1000)]), list => list.length ? open.set(list.map(([p]) => ({ ...p, ongoing: true }))) : empty(L('문제가 없습니다', 'No problems')))),
    flat(L('지난 알림', 'Past alerts'), null, null, holder)];
}

function channelDialog(old) {
  let kind = old?.kind || 'slack';
  const input = (value, attrs) => h('input', { value: value ?? '', ...attrs });
  const name = input(old?.name, { maxlength: 60, required: true });
  const url = { slack: input('', { type: 'url', placeholder: old?.kind === 'slack' ? old.hint : 'https://hooks.slack.com/services/…', autocomplete: 'off' }), discord: input('', { type: 'url', placeholder: old?.kind === 'discord' ? old.hint : 'https://discord.com/api/webhooks/…', autocomplete: 'off' }) };
  const to = input(old?.to?.join(', '), { autocomplete: 'off' }), host = input(old?.host, { placeholder: 'smtp.gmail.com', autocomplete: 'off' }), port = input(old?.port || 587, { type: 'number', min: 1, max: 65535 });
  const user = input(old?.user, { autocomplete: 'off' }), password = input('', { type: 'password', autocomplete: 'new-password', placeholder: old?.has_password ? L('저장됨', 'Saved') : '' }), sender = input(old?.sender !== old?.user ? old?.sender : '', { autocomplete: 'off' });
  const level = h('select', {}, Object.entries(LEVEL_CHOICES).map(([k, label]) => h('option', { value: k, selected: k === (old?.level || 'info') }, label)));
  const holder = h('div', { class: 'stack' }), seg = h('div', { class: 'seg', role: 'group', 'aria-label': L('종류', 'Type') });
  const draw = () => {
    seg.replaceChildren(...Object.entries(CHANNELS).map(([k, label]) => h('button', { type: 'button', 'aria-pressed': String(k === kind), onclick: () => { kind = k; draw(); } }, label)));
    holder.replaceChildren(...(kind === 'email' ? [field(L('받는 주소', 'Send to'), to, L('여러 명이면 쉼표로 나눕니다', 'Separate several with commas')),
      h('div', { class: 'row tops smtp' }, field(L('SMTP 서버', 'SMTP server'), host), field(L('포트', 'Port'), port)),
      h('div', { class: 'row tops' }, field(L('계정', 'Account'), user), field(L('비밀번호', 'Password'), password, L('Gmail은 앱 비밀번호를 넣습니다', 'For Gmail, use an app password'))),
      field(L('보내는 주소', 'Send from'), sender, L('계정이 메일 주소와 다를 때만 넣습니다', 'Only if the account is not an email address'))]
      : [field(L('웹훅 주소', 'Webhook URL'), url[kind], kind === 'slack' ? L('슬랙 앱 설정의 Incoming Webhooks에서 만듭니다', 'Created under Incoming Webhooks in your Slack app') : L('디스코드 채널 편집 > 연동 > 웹후크에서 만듭니다', 'Created under Edit Channel > Integrations > Webhooks'))]));
  };
  const values = () => ({ ...(old && { id: old.id }), kind, name: name.value, level: level.value, lang: KO ? 'ko' : 'en',
    ...(kind === 'email' ? { to: to.value, host: host.value, port: port.value, user: user.value, password: password.value, sender: sender.value } : { url: url[kind].value }) });
  const result = h('p', { class: 'small', role: 'status', hidden: true });
  const test = busy(L('시험 보내기', 'Send a test'), async () => {
    const r = await api('/api/notify/test', { ...values(), name: name.value || CHANNELS[kind] });
    result.textContent = r.ok ? L('시험 알림을 보냈습니다.', 'Test alert sent.') : explainAlert(r); result.className = r.ok ? 'small' : 'form-error'; result.hidden = false;
  });
  draw();
  formDialog(old ? L('받을 곳 수정', 'Edit destination') : L('받을 곳 추가', 'Add destination'), [seg, field(L('이름', 'Name'), name), holder, field(L('받을 알림', 'Alerts to send'), level), result], old ? L('저장', 'Save') : L('추가', 'Add'),
    async () => { const r = await api('/api/notify/channels', values()); return r.ok ? r : { ...r, text: explainAlert(r) }; }, false, [test]);
}
const explainAlert = r => explain(r) + (r.detail && r.reason !== 'cannot_reach' ? ` (${r.detail})` : '');

function channelsSection() {
  const list = paged(items => table([{ label: L('이름', 'Name') }, { label: L('종류', 'Type') }, { label: L('받을 알림', 'Alerts') }, { label: L('상태', 'Status') }, { label: L('마지막 전송', 'Last sent') }, { label: '', end: true }], items.map(c => ({ cells: [
    h('span', { class: 'alert-text' }, h('strong', { class: 'break' }, c.name), h('span', { class: 'muted small break' }, c.to?.join(', ') || c.hint)), CHANNELS[c.kind], LEVEL_CHOICES[c.level],
    c.error ? h('span', { class: 'alert-text' }, h('span', {}, h('span', { class: 'tag bad' }, L('보내지 못함', 'Failed'))), h('span', { class: 'muted small' }, explainAlert({ reason: c.error, detail: c.detail }))) : c.sent_at ? h('span', { class: 'tag ok' }, L('정상', 'Working')) : h('span', { class: 'tag' }, L('보낸 적 없음', 'Not used yet')),
    c.sent_at ? when(c.sent_at * 1000) : '-',
    h('span', { class: 'tools' }, busy(L('시험 보내기', 'Test'), () => act('/api/notify/test', { id: c.id }, L('시험 알림을 보냈습니다', 'Test alert sent')), 'plain'), button(L('수정', 'Edit'), () => channelDialog(c), 'plain'),
      button(L('삭제', 'Delete'), async () => { if (await confirmDialog(L(`${josa(c.name, '을/를')} 삭제할까요?`, `Delete ${c.name}?`), L('이곳으로는 더 이상 알림을 보내지 않습니다.', 'Alerts are no longer sent there.'), L('삭제', 'Delete'))) act(`/api/notify/channels/${c.id}`, undefined, L('삭제했습니다', 'Deleted'), 'DELETE'); }, 'plain danger'))] }))));
  return h('section', { class: 'flat' }, h('div', { class: 'flat-head' }, h('h2', {}, L('받을 곳', 'Destinations')), button(L('추가', 'Add'), () => channelDialog(), 'primary')),
    live(d => d.notify.channels, items => items.length ? list.set(items) : empty(L('알림을 받을 곳이 없습니다', 'No destinations yet'))));
}

function rulesSection() {
  const minutes = ['', L('분 넘게', 'min or longer')];
  const GROUPS = [
    [L('연결', 'Connections'), { tunnel_down: [L('터널이 끊김', 'A tunnel is down'), minutes], service_down: [L('서비스가 응답하지 않음', 'A service is not responding'), minutes],
      server_down: [L('서버가 응답하지 않음', 'A server is not responding'), minutes], cert: [L('인증서를 발급하거나 갱신하지 못함', 'A certificate could not be issued or renewed')] }],
    [L('보안', 'Security'), { login_new: [L('처음 보는 곳에서 대시보드 로그인', 'Dashboard sign-in from a new place')], login_blocked: [L('로그인에 5번 실패한 IP 차단', 'An IP was blocked after 5 failed sign-ins')],
      bad_token: [L('잘못된 토큰으로 연결 시도', 'Connections with a wrong token'), [L('10분에', 'More than'), L('번 넘게', 'in 10 min')]] }],
    [L('트래픽', 'Traffic'), { visits_up: [L('접속이 갑자기 늘어남', 'Sudden rise in visits'), [L('평소의', 'Over'), L('배 넘게', 'times the usual')]], traffic_up: [L('전송량이 갑자기 늘어남', 'Sudden rise in traffic'), [L('평소의', 'Over'), L('배 넘게', 'times the usual')]],
      errors: [L('오류 응답(5xx)이 많음', 'Many error responses (5xx)'), [L('요청의', 'Over'), L('% 넘게', '% of requests')]], limit: [L('사용량 한도에 가까워짐', 'Close to a usage limit'), [L('한도의', 'From'), L('% 이상', '% of the limit')]] }],
    [L('서버 상태', 'Server'), { disk: [L('디스크 공간이 모자람', 'Low disk space'), ['', L('% 넘게 사용', '% used or more')]], restarted: [L('서버가 꺼졌다가 다시 켜짐', 'The server was off and came back')], update: [L('새 버전이 나옴', 'A new version is available')] }],
  ];
  const rules = state.snap.notify.rules, inputs = {};
  const row = ([kind, [label, unit]]) => {
    const rule = rules[kind], on = h('input', { type: 'checkbox', checked: rule.on }), value = unit && h('input', { type: 'number', value: rule.value, min: rule.low, max: rule.high, required: true, 'aria-label': label });
    const line = h('div', { class: 'rule' }, h('label', { class: 'check' }, on, label), unit && h('span', { class: 'rule-when' }, unit[0], value, unit[1]), levelTag(rule.level));
    const show = () => { line.classList.toggle('off', !on.checked); if (value) value.disabled = !on.checked; };
    on.addEventListener('change', show); show();
    inputs[kind] = () => ({ on: on.checked, ...(value && { value: +value.value }) });
    return line;
  };
  return h('form', { class: 'side-body', onsubmit: e => { e.preventDefault(); act('/api/notify/rules', Object.fromEntries(Object.entries(inputs).map(([k, read]) => [k, read()])), L('저장했습니다', 'Saved')); } },
    GROUPS.map(([title, items]) => flat(title, null, null, h('div', { class: 'rules' }, Object.entries(items).map(row)))),
    h('div', { class: 'form-foot' }, h('button', { class: 'btn primary', type: 'submit' }, L('저장', 'Save'))));
}

function refusedSection() {
  const list = paged(alerts => table([{ label: L('시각', 'Time') }, { label: L('터널', 'Tunnel') }, { label: L('이유', 'Reason') }, { label: 'IP' }, { label: L('국가', 'Country') }],
    alerts.map(a => ({ cells: [when(a.at), h('span', { class: 'break' }, a.tunnel || '-'), ALERTS[a.reason] || a.reason, ipText(a.peer_ip), country(a.country)] }))));
  return h('section', { class: 'flat' }, h('div', { class: 'flat-head' }, h('h2', {}, L('거부된 연결', 'Refused connections')),
    live(d => d.registration_alerts.length, n => n > 0 && button(L('모두 지우기', 'Clear all'), () => act('/api/admin/alerts/clear', {}, L('목록을 비웠습니다', 'Cleared'))))),
  live(d => d.registration_alerts, alerts => alerts.length ? list.set(alerts.slice().reverse()) : empty(L('거부된 연결이 없습니다', 'Nothing has been refused'))));
}

function noticePage(section = '') {
  const SECTIONS = {
    '': [L('발생한 문제', 'Problems'), d => d.notify.open.length ? L(`지금 ${d.notify.open.length}건`, `${d.notify.open.length} open`) : L('지금 문제 없음', 'None right now'), problemsSection],
    channels: [L('받을 곳', 'Destinations'), d => { const all = d.notify.channels, bad = all.filter(c => c.error).length; return all.length ? L(`${all.length}곳`, `${all.length}`) + (bad ? L(` · ${bad}곳 보내지 못함`, ` · ${bad} failing`) : '') : L('없음', 'None'); }, channelsSection],
    rules: [L('감지할 문제', 'What to detect'), d => L(`${Object.values(d.notify.rules).filter(r => r.on).length}개 켜짐`, `${Object.values(d.notify.rules).filter(r => r.on).length} on`), rulesSection],
    refused: [L('거부된 연결', 'Refused connections'), d => L(`${d.registration_alerts.length}건`, `${d.registration_alerts.length}`), refusedSection],
  };
  if (!SECTIONS[section]) section = '';
  return [
    h('div', { class: 'head' }, h('div', {}, h('h1', {}, L('알림', 'Alerts')))),
    h('div', { class: 'side' }, h('nav', { 'aria-label': L('알림', 'Alerts') }, Object.entries(SECTIONS).map(([key, [label, short]]) => h('a', { href: '#/notice' + (key && '/' + key), 'aria-current': key === section && 'page' }, h('b', {}, label), live(short, text => h('small', {}, text))))),
      h('div', { class: 'side-body' }, SECTIONS[section][2]())),
  ];
}

/* ===== 로그 ===== */
function logsPage() {
  const box = h('div', { class: 'log', tabindex: 0, 'aria-label': L('로그', 'Log') });
  const filter = h('input', { type: 'search', placeholder: L('찾을 내용', 'Filter'), 'aria-label': L('찾을 내용', 'Filter'), style: 'width:13rem', oninput: () => draw() });
  const source = h('select', { style: 'width:auto', 'aria-label': L('로그 파일', 'Log file'), onchange: () => pick(source.value) }, h('option', { value: '' }, L('실시간', 'Live')));
  const download = button(L('내려받기', 'Download'), async () => {
    const name = source.value, r = await api(`/api/logs/get?mode=full&name=${encodeURIComponent(name)}`, undefined, undefined, true);
    if (!r.ok) return toast(explain(r), true);
    const url = URL.createObjectURL(r.blob);
    h('a', { href: url, download: name }).click();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  }, '', { hidden: true });
  const clear = button(L('비우기', 'Clear'), () => act('/api/admin/logs/clear', {}, L('실시간 로그를 비웠습니다', 'Live log cleared')));
  let file = null;
  const line = text => h('div', { class: /FAIL|BLOCK|REJECT|ERROR/.test(text) ? 'bad' : /WARN|FLAG/.test(text) ? 'warn' : null }, text);
  const match = text => !filter.value || text.toLowerCase().includes(filter.value.toLowerCase());
  const atEnd = () => box.scrollHeight - box.scrollTop - box.clientHeight < 40;
  function draw() {
    const rows = (file ?? state.logs).filter(match);
    box.replaceChildren(...(rows.length ? rows.map(line) : [h('p', { class: 'muted centered' }, filter.value ? L('일치하는 줄이 없습니다.', 'No matching lines.') : L('아직 로그가 없습니다.', 'Nothing logged yet.'))]));
    box.scrollTop = box.scrollHeight;
  }
  async function pick(name) {
    clear.hidden = !!name; download.hidden = !name;
    if (!name) { file = null; return draw(); }
    const r = await api(`/api/logs/get?name=${encodeURIComponent(name)}`);
    if (!r.ok) return toast(explain(r), true);
    file = r.text.split('\n');
    if (r.truncated) toast(L('최근 1,000줄', 'Last 1,000 lines'));
    draw();
  }
  logSinks.add(text => {
    if (file) return;
    if (text === null) return draw();
    if (!match(text)) return;
    const follow = atEnd();
    if (box.firstChild?.nodeName === 'SPAN') box.replaceChildren();
    box.append(line(text));
    while (box.childElementCount > 500) box.firstChild.remove();
    if (follow) box.scrollTop = box.scrollHeight;
  });
  api('/api/logs/list').then(r => r.ok && source.append(...r.files.map(f => h('option', { value: f.name }, `${f.name === 'server.log' ? L('오늘', 'Today') : f.name.replace('server.log.', '')} (${size(f.size)})`))));
  setTimeout(draw);
  return [h('div', { class: 'head' }, h('h1', {}, L('로그', 'Logs'))), h('section', { class: 'panel' }, h('header', {}, h('div', { class: 'actions' }, source, filter), h('div', { class: 'actions' }, download, clear)), box)];
}

/* ===== 시작 ===== */
$('skip').textContent = L('본문으로 건너뛰기', 'Skip to content');
const nextTheme = { '': 'light', light: 'dark', dark: '' };
const themeLabel = t => ({ '': L('테마: 자동', 'Theme: auto'), light: L('테마: 밝게', 'Theme: light'), dark: L('테마: 어둡게', 'Theme: dark') }[t]);
const themeButton = button(themeLabel(store.get('theme') || ''), () => {
  const t = nextTheme[store.get('theme') || ''];
  store.set('theme', t || null);
  if (t) document.documentElement.dataset.theme = t; else delete document.documentElement.dataset.theme;
  themeButton.textContent = themeLabel(t);
}, 'plain');
$('tools').append(themeButton, button(KO ? 'English' : '한국어', () => { store.set('lang', KO ? 'en' : 'ko'); location.reload(); }, 'plain'), button(L('로그아웃', 'Sign out'), async () => { await api('/api/logout', {}); signedOut(); }, 'plain'));
renderNav();
$('view').append(h('p', { class: 'muted' }, L('불러오는 중…', 'Loading…')));
addEventListener('hashchange', () => { route(); scrollTo(0, 0); $('view').focus({ preventScroll: true }); });
connect();
})();
