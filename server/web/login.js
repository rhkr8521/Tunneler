'use strict';
(() => {
  const saved = localStorage.getItem('tunneler.lang');
  const ko = saved ? saved === 'ko' : navigator.language.toLowerCase().startsWith('ko');
  const theme = localStorage.getItem('tunneler.theme');
  if (theme) document.documentElement.dataset.theme = theme;
  document.documentElement.lang = ko ? 'ko' : 'en';
  const text = ko ? {
    username: '아이디', password: '비밀번호', signin: '로그인', busy: '확인하는 중…',
    invalid_credentials: '아이디 또는 비밀번호가 맞지 않습니다.',
    too_many_attempts: s => `로그인에 여러 번 실패했습니다. ${s}초 뒤에 다시 시도하세요.`,
    left: n => ` ${n}번 더 틀리면 이 IP가 차단됩니다.`,
    ip_blocked: ip => `로그인에 5번 실패해 이 IP(${ip})를 차단했습니다. 서버에서 sudo tunneler-server unblock ${ip} 를 실행하면 풀립니다.`,
    code: '인증 번호', code_hint: 'Google Authenticator 앱에 나온 6자리 번호를 입력하세요.', back: '처음으로',
    invalid_code: '인증 번호가 맞지 않습니다. 새 번호가 나오면 다시 입력하세요.', empty_code: '6자리 번호를 입력하세요.',
    forbidden_by_ip: '이 IP에서는 대시보드에 접속할 수 없습니다.',
    admin_not_configured: '관리자 계정이 설정되지 않았습니다. 서버에서 sudo tunneler-server setup을 실행하세요.',
    access: '이 주소는 로그인한 사람만 볼 수 있습니다.', access_denied: u => `${u} 사용자는 이 주소를 볼 수 없습니다. 다른 사용자로 로그인하세요.`,
    not_allowed: '이 주소를 볼 권한이 없습니다.', bad_target: '주소가 올바르지 않습니다. 처음 주소로 다시 접속하세요.',
    empty: '아이디와 비밀번호를 입력하세요.', network: '서버에 연결할 수 없습니다. 잠시 뒤 다시 시도하세요.',
    storage: '브라우저가 사이트 데이터를 저장하지 못하게 되어 있습니다. 이 주소의 쿠키와 사이트 데이터를 허용하세요.',
  } : {
    username: 'Username', password: 'Password', signin: 'Sign in', busy: 'Checking…',
    invalid_credentials: 'The username or password is incorrect.',
    too_many_attempts: s => `Too many failed attempts. Try again in ${s} seconds.`,
    left: n => ` ${n} more failed ${n === 1 ? 'attempt' : 'attempts'} will block this IP address.`,
    ip_blocked: ip => `This IP address (${ip}) is blocked after 5 failed sign-ins. To release it, run sudo tunneler-server unblock ${ip} on the server.`,
    code: 'Verification code', code_hint: 'Enter the 6-digit code from Google Authenticator.', back: 'Start over',
    invalid_code: 'That code is not right. Try the next one the app shows.', empty_code: 'Enter the 6-digit code.',
    forbidden_by_ip: 'The dashboard is not available from this IP address.',
    admin_not_configured: 'No admin account is set up. Run sudo tunneler-server setup on the server.',
    access: 'Sign in to open this address.', access_denied: u => `${u} cannot open this address. Sign in as someone else.`,
    not_allowed: 'You do not have access to this address.', bad_target: 'That address is not valid. Open the original address again.',
    empty: 'Enter your username and password.', network: 'Cannot reach the server. Try again shortly.',
    storage: 'The browser is not allowed to store site data. Allow cookies and site data for this address.',
  };
  for (const node of document.querySelectorAll('[data-t]')) node.textContent = text[node.dataset.t];
  const access = location.pathname === '/access';
  const form = document.getElementById('login');
  const error = document.getElementById('error');
  const button = form.querySelector('button');
  const second = document.getElementById('second'), back = document.getElementById('back');
  let timer = 0, asking = false;
  const ask = on => {  // 비밀번호가 맞으면 인증 번호만 묻는다
    asking = on;
    document.getElementById('account').hidden = on;
    second.hidden = back.hidden = !on;
    form.code.value = '';
    (on ? form.code : form.password).focus();
  };
  if (back) back.addEventListener('click', () => { form.password.value = ''; show(''); ask(false); });
  // 이미 로그인되어 있으면 바로 연다
  let key = null;
  try { key = !access && localStorage.getItem('tunneler.key'); } catch { /* 저장소를 쓸 수 없는 환경 */ }
  if (key) fetch('/api/session', { headers: { 'X-Tunneler-Key': key } }).then(r => { if (r.ok) location.replace('/dashboard' + location.hash); }, () => {});
  const to = new URLSearchParams(location.search).get('to');
  if (access) enter();
  const show = message => { error.textContent = message; error.hidden = !message; };

  // 이미 로그인한 브라우저는 비밀번호를 묻지 않고 보낸다. 쿠키가 막혀 바로 되돌아온 경우에는 로그인 화면을 보여 준다
  async function enter() {
    let session = null, last = [];
    try {
      session = localStorage.getItem('tunneler.access');
      last = JSON.parse(sessionStorage.getItem('tunneler.sent') || '[]');
    } catch { /* 저장소를 쓸 수 없는 환경 */ }
    if (!session || (last[0] === to && Date.now() - last[1] < 10000)) return;
    document.body.hidden = true;
    try {
      const response = await fetch('/access/session', {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ session, to }),
      });
      const data = await response.json();
      if (data.ok) {
        sessionStorage.setItem('tunneler.sent', JSON.stringify([to, Date.now()]));
        location.replace(data.location);
        return;
      }
      if (data.reason === 'not_allowed') document.getElementById('note').textContent = text.access_denied(data.user);
    } catch { /* 아래에서 로그인 화면을 보여 준다 */ }
    document.body.hidden = false;
    form.username.focus();
  }

  function countdown(seconds) {
    clearInterval(timer);
    const tick = () => {
      button.disabled = seconds > 0;
      show(seconds > 0 ? text.too_many_attempts(seconds) : '');
      if (seconds-- <= 0) clearInterval(timer);
    };
    tick();
    timer = setInterval(tick, 1000);
  }

  form.addEventListener('submit', async event => {
    event.preventDefault();
    const username = form.username.value.trim();
    const password = form.password.value;
    const code = asking ? form.code.value.replace(/\s/g, '') : '';
    if (!username || !password) return show(text.empty);
    if (asking && !/^\d{6}$/.test(code)) { form.code.focus(); return show(text.empty_code); }
    show('');
    button.disabled = true;
    button.textContent = text.busy;
    try {
      const response = await fetch(access ? '/access/login' : '/api/login', {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username, password, code, to }),
      });
      const data = await response.json();
      // 쿠키와 달리 이 저장소는 포트까지 같아야 읽을 수 있다. 쿠키만 새어 나가도 대시보드에 들어올 수 없다
      if (data.ok && !access) try { localStorage.setItem('tunneler.key', data.key); } catch { return show(text.storage); }
      if (data.ok && access) try { localStorage.setItem('tunneler.access', data.session); } catch { /* 다음에 다시 로그인한다 */ }
      if (data.ok) { location.replace(access ? data.location : '/dashboard' + location.hash); return; }
      if (data.reason === 'code_required') ask(true);
      else if (data.reason === 'ip_blocked') show(text.ip_blocked(data.ip));
      else if (data.retry_after > 0) countdown(data.retry_after);
      else show(typeof text[data.reason] === 'string' ? text[data.reason] + (data.left ? text.left(data.left) : '') : text.network);
      if (data.reason === 'invalid_credentials') { if (asking) ask(false); form.password.select(); }
      if (data.reason === 'invalid_code') form.code.select();
    } catch {
      show(text.network);
    }
    button.textContent = text.signin;
    if (!button.disabled || !error.textContent.match(/\d/)) button.disabled = false;
  });
})();
