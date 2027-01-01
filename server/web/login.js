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
    forbidden_by_ip: '이 IP에서는 대시보드에 접속할 수 없습니다.',
    admin_not_configured: '관리자 계정이 설정되지 않았습니다. 서버에서 sudo tunneler-server setup을 실행하세요.',
    access: '이 주소는 로그인한 사람만 볼 수 있습니다.', access_denied: u => `${u} 사용자는 이 주소를 볼 수 없습니다. 다른 사용자로 로그인하세요.`,
    not_allowed: '이 주소를 볼 권한이 없습니다.', bad_target: '주소가 올바르지 않습니다. 처음 주소로 다시 접속하세요.',
    empty: '아이디와 비밀번호를 입력하세요.', network: '서버에 연결할 수 없습니다. 잠시 뒤 다시 시도하세요.',
  } : {
    username: 'Username', password: 'Password', signin: 'Sign in', busy: 'Checking…',
    invalid_credentials: 'The username or password is incorrect.',
    too_many_attempts: s => `Too many failed attempts. Try again in ${s} seconds.`,
    forbidden_by_ip: 'The dashboard is not available from this IP address.',
    admin_not_configured: 'No admin account is set up. Run sudo tunneler-server setup on the server.',
    access: 'Sign in to open this address.', access_denied: u => `${u} cannot open this address. Sign in as someone else.`,
    not_allowed: 'You do not have access to this address.', bad_target: 'That address is not valid. Open the original address again.',
    empty: 'Enter your username and password.', network: 'Cannot reach the server. Try again shortly.',
  };
  for (const node of document.querySelectorAll('[data-t]')) {
    const t = text[node.dataset.t];
    node.textContent = typeof t === 'function' ? t(node.dataset.user) : t;
  }
  const access = location.pathname === '/access';
  const form = document.getElementById('login');
  const error = document.getElementById('error');
  const button = form.querySelector('button');
  let timer = 0;
  const show = message => { error.textContent = message; error.hidden = !message; };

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
    if (!username || !password) return show(text.empty);
    show('');
    button.disabled = true;
    button.textContent = text.busy;
    try {
      const response = await fetch(access ? '/access/login' : '/api/login', {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username, password, to: new URLSearchParams(location.search).get('to') }),
      });
      const data = await response.json();
      if (data.ok) { location.replace(access ? data.location : '/dashboard' + location.hash); return; }
      if (data.retry_after > 0) countdown(data.retry_after);
      else show(typeof text[data.reason] === 'string' ? text[data.reason] : text.network);
      if (data.reason === 'invalid_credentials') form.password.select();
    } catch {
      show(text.network);
    }
    button.textContent = text.signin;
    if (!button.disabled || !error.textContent.match(/\d/)) button.disabled = false;
  });
})();
