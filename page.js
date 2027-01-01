{
  const root = document.documentElement, toggle = document.getElementById('language');
  const show = lang => { root.lang = lang; toggle.textContent = lang === 'ko' ? 'English' : '한국어'; document.title = lang === 'ko' ? 'Tunneler 설치' : 'Install Tunneler'; };
  document.getElementById('year').textContent = new Date().getFullYear();
  let saved = null;
  try { saved = localStorage.getItem('lang'); } catch { /* 저장소를 막아 둔 브라우저 */ }
  show(saved === 'ko' || saved === 'en' ? saved : /^ko/i.test(navigator.language) ? 'ko' : 'en');
  toggle.addEventListener('click', () => {
    show(root.lang === 'ko' ? 'en' : 'ko');
    try { localStorage.setItem('lang', root.lang); } catch { /* 다음에 다시 고르면 된다 */ }
  });
  for (const button of document.querySelectorAll('[data-copy]')) {
    const label = button.innerHTML;
    button.addEventListener('click', async () => {
      const source = document.getElementById(button.dataset.copy);
      try {
        await navigator.clipboard.writeText(source.textContent);
        button.textContent = root.lang === 'ko' ? '복사했습니다' : 'Copied';
        setTimeout(() => { button.innerHTML = label; }, 1500);
      } catch { getSelection().selectAllChildren(source); }
    });
  }
}
