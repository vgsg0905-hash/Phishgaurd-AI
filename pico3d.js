/* Original 3D Pico (Three.js). If 3D cannot load, the flat Pico stays. */
(() => {
  const buddy = document.getElementById('buddy'), btn = document.getElementById('pico');
  if (!buddy || !btn) return;
  const calm = matchMedia('(prefers-reduced-motion: reduce)').matches;
  let mx = innerWidth / 2, my = innerHeight / 2;
  addEventListener('pointermove', e => { mx = e.clientX; my = e.clientY; });

  // suggestions when the cursor rests on a control
  const tips = { '#run': 'Press to check this email.', '#raw': 'Paste the whole email here, headers too.', '#headers': 'Headers show SPF, DKIM and DMARC results.',
    '#sender': 'Optional: the address it claims to be from.', '#subject': 'Optional: the subject line.', '#drop': 'Drop a saved .eml file here.',
    '#u': 'Paste a link. I will not open it.', '#find': 'Search your cases.', '#sev': 'Filter by severity.', '#notes': 'Write what you checked and decided.',
    '[data-s=phish]': 'Try this to see warning signs.', '[data-s=legit]': 'Try this to compare a calmer email.', '[data-v]': 'Open this screen.', '.b': 'Save a copy of this report.' };
  let last;
  document.addEventListener('pointerover', e => {
    for (const [sel, text] of Object.entries(tips)) {
      const el = e.target.closest(sel);
      if (el && el !== last) { last = el; const s = buddy.querySelector('span'); s.textContent = text; s.hidden = false; return; }
    }
  });

  // drifting background particles that link to the cursor
  if (!calm) {
    const c = document.createElement('canvas'); c.style.cssText = 'position:fixed;inset:0;z-index:-1;pointer-events:none'; document.body.append(c);
    const x = c.getContext('2d'), dots = Array.from({ length: 70 }, () => [Math.random(), Math.random(), Math.random() - .5, Math.random() - .5]);
    (function draw() {
      if (c.width !== innerWidth || c.height !== innerHeight) { c.width = innerWidth; c.height = innerHeight; }
      x.clearRect(0, 0, c.width, c.height);
      for (const d of dots) {
        d[0] = (d[0] + d[2] / 3000 + 1) % 1; d[1] = (d[1] + d[3] / 3000 + 1) % 1;
        const px = d[0] * c.width, py = d[1] * c.height;
        x.fillStyle = '#00d4ff88'; x.fillRect(px, py, 2, 2);
        if (Math.hypot(px - mx, py - my) < 150) { x.strokeStyle = '#786bff66'; x.beginPath(); x.moveTo(px, py); x.lineTo(mx, my); x.stroke(); }
      }
      requestAnimationFrame(draw);
    })();
  }

  if (!window.THREE) return;
  let renderer;
  try { renderer = new THREE.WebGLRenderer({ alpha: true, antialias: true }); } catch (e) { return; }
  const T = THREE, scene = new T.Scene(), camera = new T.PerspectiveCamera(35, .85, .1, 50);
  camera.position.z = 7;
  renderer.setPixelRatio(Math.min(devicePixelRatio, 2)); renderer.setSize(170, 200);
  scene.add(new T.HemisphereLight(0xffffff, 0x334477, .9));
  const sun = new T.DirectionalLight(0xffffff, .6); sun.position.set(2, 3, 4); scene.add(sun);
  const rim = new T.PointLight(0x00d4ff, 1.2, 12); rim.position.set(-3, 0, 1); scene.add(rim);
  const white = new T.MeshPhongMaterial({ color: 0xf4f7ff, shininess: 90 }), dark = new T.MeshPhongMaterial({ color: 0x0a1020, shininess: 140 }),
    accent = new T.MeshPhongMaterial({ color: 0x786bff, shininess: 80 }), glow = new T.MeshBasicMaterial({ color: 0x22e5ff }), lamp = new T.MeshBasicMaterial({ color: 0x22c55e });
  const add = (parent, geo, mat, x, y, z, sx = 1, sy = 1, sz = 1) => { const m = new T.Mesh(geo, mat); m.position.set(x, y, z); m.scale.set(sx, sy, sz); parent.add(m); return m; };
  const ball = r => new T.SphereGeometry(r, 32, 24);
  const bot = new T.Group(), head = new T.Group(); scene.add(bot); bot.add(head); head.position.y = .45;
  add(head, ball(1), white, 0, 0, 0, 1.2, 1, 1);
  add(head, ball(.82), dark, 0, 0, .55, 1.15, .8, .6);
  const eyes = [-.33, .33].map(x => { const e = add(head, ball(.15), glow, x, .04, 1.02, 1, 1.3, .35); add(e, ball(.04), new T.MeshBasicMaterial({ color: 0xffffff }), .05, .05, .14); return e; });
  const mouth = add(head, new T.TorusGeometry(.13, .025, 8, 24, Math.PI), glow, 0, -.2, 1.03);
  [-1.2, 1.2].forEach(x => { add(head, ball(.27), accent, x, 0, 0, .6, 1, 1); });
  add(head, new T.CylinderGeometry(.035, .035, .35), accent, 0, 1.1, 0); add(head, ball(.12), lamp, 0, 1.33, 0);
  add(bot, ball(.6), white, 0, -.95, 0, 1, .95, .85); add(bot, ball(.14), glow, 0, -.85, .5, 1, 1, .4);
  const arms = [-1, 1].map(s => { const a = new T.Group(); a.position.set(s * .58, -.7, 0); bot.add(a); add(a, ball(.2), white, s * .18, -.25, 0, .8, 1.7, .8); return a; });
  [-.28, .28].forEach(x => add(bot, ball(.24), accent, x, -1.55, .08, 1, .65, 1.25));
  btn.querySelector('svg').style.display = 'none'; btn.append(renderer.domElement);

  let wave = 0;
  new MutationObserver(() => wave = 90).observe(buddy.querySelector('span'), { childList: true });
  const tip = buddy.querySelector('#tip');
  let t = 0;
  (function frame() {
    t++;
    const box = btn.getBoundingClientRect(), dx = Math.max(-1, Math.min(1, (mx - box.x - box.width / 2) / 500)), dy = Math.max(-1, Math.min(1, (my - box.y - box.height / 3) / 400));
    head.rotation.y += (dx * .7 - head.rotation.y) * .1; head.rotation.x += (dy * .4 - head.rotation.x) * .1;
    const blink = t % 220 < 8 ? .15 : 1.3;
    eyes.forEach((e, i) => { e.position.x = (i ? .33 : -.33) + dx * .07; e.position.y = .04 - dy * .05; e.scale.y = blink; });
    const mood = tip.getAttribute('fill') || '#22C55E'; lamp.color.set(mood);
    mouth.rotation.z = mood === '#EF4444' ? 0 : Math.PI;
    if (!calm) bot.position.y = Math.sin(t / 35) * .07;
    arms[1].rotation.z = wave > 0 ? (wave--, 1.9 + Math.sin(t / 5) * .35) : .15;
    arms[0].rotation.z = -.15;
    renderer.render(scene, camera); requestAnimationFrame(frame);
  })();
})();
