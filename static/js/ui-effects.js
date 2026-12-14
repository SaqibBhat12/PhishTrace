(() => {
  'use strict';

  const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const clock = document.getElementById('terminal-clock');
  const progress = document.getElementById('scroll-progress');
  const flash = document.getElementById('click-flash');
  const transition = document.getElementById('route-transition');

  // Low-contrast phosphor rain. It is decorative only and pauses in hidden tabs.
  const canvas = document.getElementById('matrix-rain');
  if (canvas && !reduced) {
    const ctx = canvas.getContext('2d', { alpha: true });
    const glyphs = '01ABCDEFGHIJKLMNOPQRSTUVWXYZ{}[]<>/\\=+*#:$%';
    const fontSize = 13;
    let columns = 0;
    let drops = [];
    let frame = 0;
    let animationId = 0;
    const resize = () => {
      const ratio = Math.min(window.devicePixelRatio || 1, 1.25);
      canvas.width = Math.floor(window.innerWidth * ratio);
      canvas.height = Math.floor(window.innerHeight * ratio);
      canvas.style.width = `${window.innerWidth}px`;
      canvas.style.height = `${window.innerHeight}px`;
      ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
      columns = Math.ceil(window.innerWidth / fontSize);
      drops = Array.from({ length: columns }, () => Math.random() * -120);
      ctx.font = `${fontSize}px monospace`;
    };
    const draw = () => {
      if (document.hidden) { animationId = 0; return; }
      frame += 1;
      if (frame % 2 === 0) {
        ctx.fillStyle = 'rgba(0, 4, 1, 0.075)';
        ctx.fillRect(0, 0, window.innerWidth, window.innerHeight);
        for (let i = 0; i < columns; i += 1) {
          if (Math.random() > 0.54) continue;
          const char = glyphs[Math.floor(Math.random() * glyphs.length)];
          ctx.fillStyle = Math.random() > 0.94 ? 'rgba(148,255,161,.34)' : 'rgba(45,255,83,.15)';
          ctx.fillText(char, i * fontSize, drops[i] * fontSize);
          if (drops[i] * fontSize > window.innerHeight && Math.random() > 0.978) drops[i] = 0;
          drops[i] += 0.34 + Math.random() * 0.42;
        }
      }
      animationId = window.requestAnimationFrame(draw);
    };
    const start = () => { if (!animationId && !document.hidden) animationId = window.requestAnimationFrame(draw); };
    resize(); start();
    window.addEventListener('resize', resize, { passive: true });
    document.addEventListener('visibilitychange', start);
  }

  // Boot text and local clock.
  const updateClock = () => {
    if (clock) clock.textContent = new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false }).format(new Date());
  };
  updateClock(); window.setInterval(updateClock, 1000);
  document.body.classList.add('terminal-ready');

  // Scroll progress, plus an unobtrusive entry animation as panels reach view.
  let scrollQueued = false;
  const updateScroll = () => {
    const max = document.documentElement.scrollHeight - window.innerHeight;
    const amount = max > 0 ? Math.min(100, Math.max(0, window.scrollY / max * 100)) : 0;
    document.documentElement.style.setProperty('--scroll-progress', `${amount}%`);
    if (progress) progress.style.transform = `scaleX(${amount / 100})`;
    scrollQueued = false;
  };
  window.addEventListener('scroll', () => { if (!scrollQueued) { scrollQueued = true; window.requestAnimationFrame(updateScroll); } }, { passive: true });
  updateScroll();

  const revealItems = document.querySelectorAll('.page-heading, .signal-hero, .metric-card, .work-panel, .case-header, .about-card, .empty-state');
  if (!reduced && 'IntersectionObserver' in window) {
    const observer = new IntersectionObserver(entries => entries.forEach(entry => {
      if (entry.isIntersecting) { entry.target.classList.add('is-visible'); observer.unobserve(entry.target); }
    }), { threshold: 0.06, rootMargin: '0px 0px -28px 0px' });
    revealItems.forEach((item, index) => { item.classList.add('terminal-reveal'); item.style.setProperty('--reveal-delay', `${Math.min(index % 7, 5) * 45}ms`); observer.observe(item); });
  } else revealItems.forEach(item => item.classList.add('is-visible'));

  // Tilt the overview cards gently with the pointer; no motion on touch/reduced-motion devices.
  if (!reduced && matchMedia('(hover: hover) and (pointer: fine)').matches) {
    document.querySelectorAll('.metric-card, .overview-grid > .work-panel, .overview-lower-grid > .work-panel').forEach(card => {
      card.classList.add('matrix-tilt');
      card.addEventListener('pointermove', event => {
        const rect = card.getBoundingClientRect();
        const x = (event.clientX - rect.left) / rect.width;
        const y = (event.clientY - rect.top) / rect.height;
        card.style.setProperty('--rx', `${((.5 - y) * 3.2).toFixed(2)}deg`);
        card.style.setProperty('--ry', `${((x - .5) * 3.2).toFixed(2)}deg`);
        card.style.setProperty('--mx', `${(x * 100).toFixed(1)}%`);
        card.style.setProperty('--my', `${(y * 100).toFixed(1)}%`);
      });
      card.addEventListener('pointerleave', () => { card.style.setProperty('--rx', '0deg'); card.style.setProperty('--ry', '0deg'); });
    });
  }

  // Green pulse at the exact click point and a small ripple on ordinary controls.
  let flashTimer;
  document.addEventListener('pointerdown', event => {
    if (flash) {
      flash.style.setProperty('--click-x', `${event.clientX}px`);
      flash.style.setProperty('--click-y', `${event.clientY}px`);
      flash.classList.remove('fire'); void flash.offsetWidth; flash.classList.add('fire');
      window.clearTimeout(flashTimer); flashTimer = window.setTimeout(() => flash.classList.remove('fire'), 560);
    }
    const control = event.target.closest('a,button,summary,[role="button"]');
    if (!control || control.closest('svg') || control.closest('.graph-canvas')) return;
    control.classList.remove('click-hit'); void control.offsetWidth; control.classList.add('click-hit');
    window.setTimeout(() => control.classList.remove('click-hit'), 440);
    if (control.matches('a[href],button,.button,.nav-link,summary')) {
      const priorPosition = control.style.position;
      const priorOverflow = control.style.overflow;
      if (getComputedStyle(control).position === 'static') control.style.position = 'relative';
      if (getComputedStyle(control).overflow === 'visible') control.style.overflow = 'hidden';
      const rect = control.getBoundingClientRect();
      const ripple = document.createElement('span'); ripple.className = 'terminal-ripple';
      ripple.style.left = `${event.clientX - rect.left}px`; ripple.style.top = `${event.clientY - rect.top}px`;
      control.appendChild(ripple); window.setTimeout(() => { ripple.remove(); control.style.position = priorPosition; control.style.overflow = priorOverflow; }, 620);
    }
  }, { passive: true });

  // Typing gets a phosphor pulse while leaving the value and caret untouched.
  let typeTimers = new WeakMap();
  document.addEventListener('input', event => {
    const field = event.target;
    if (!field.matches('input:not([type="hidden"]),textarea,select')) return;
    const zone = field.closest('form') || field;
    zone.classList.add('terminal-typing');
    window.clearTimeout(typeTimers.get(zone));
    typeTimers.set(zone, window.setTimeout(() => zone.classList.remove('terminal-typing'), 520));
  });

  // Opening a disclosure gets a small “window powering up” transition.
  document.addEventListener('toggle', event => {
    const details = event.target;
    if (!(details instanceof HTMLDetailsElement) || !details.open || reduced) return;
    details.classList.remove('terminal-open'); void details.offsetWidth; details.classList.add('terminal-open');
    window.setTimeout(() => details.classList.remove('terminal-open'), 480);
  }, true);

  // Transition between local application pages; downloads, hash links, and external links stay native.
  const showTransition = (label = 'LINKING MODULE') => {
    if (!transition) return;
    const message = transition.querySelector('strong');
    if (message) { message.dataset.label = label; message.setAttribute('aria-label', label); }
    transition.classList.add('active'); transition.setAttribute('aria-hidden', 'false');
  };
  document.addEventListener('click', event => {
    const link = event.target.closest('a[href]');
    if (!link || event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    if (link.target && link.target !== '_self' || link.hasAttribute('download') || link.getAttribute('href').startsWith('#')) return;
    const destination = new URL(link.href, window.location.href);
    if (destination.origin !== window.location.origin || destination.pathname.startsWith('/export/') || destination.pathname.startsWith('/report/')) return;
    if (destination.pathname === window.location.pathname && destination.search === window.location.search && destination.hash) return;
    event.preventDefault(); showTransition('OPENING WORKSPACE');
    window.setTimeout(() => window.location.assign(destination.href), reduced ? 0 : 170);
  });
  document.addEventListener('submit', event => {
    if (event.defaultPrevented) return;
    showTransition('RUNNING LOCAL CHECKS');
  }, true);
})();
