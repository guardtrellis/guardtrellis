// Home-page hero: draws the GuardTrellis mark (shield, woven hexagon lattice,
// green check) strand by strand, then idles with green pulses running along
// the strands over a faint hexagon lattice. Plain 2D canvas, no dependencies.
(() => {
  const canvas = document.getElementById("gt-field");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
  // logo teal/deep, lifted so both tones read on the dark hero
  const COLOR = { over: "#119596", under: "#1d5961", gap: "#061417", check: "#00c86c", grid: "#0d3c42" };
  const rad = d => (d * Math.PI) / 180;
  const hex = (r, rot) => Array.from({ length: 6 }, (_, i) => [r * Math.cos(rad(rot + 60 * i)), r * Math.sin(rad(rot + 60 * i))]);
  const lerp = (a, b, t) => [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t];

  // Mark geometry in logo units: 0,0 is the check's hexagon, the shield spans about ±1.2.
  const inner = hex(0.6, -90), ring = hex(1.05, -60);
  const strands = [
    ...ring.map((p, i) => [p, ring[(i + 1) % 6], COLOR.under]),
    ...inner.map(p => [p, [p[0] * 2.4, p[1] * 2.4], COLOR.over]),
    ...inner.map((p, i) => [p, inner[(i + 1) % 6], i % 2 ? COLOR.under : COLOR.over]),
  ];
  const check = [[-0.19, -0.04], [-0.05, 0.11], [0.26, -0.21]];
  const shield = () => {
    ctx.beginPath();
    ctx.moveTo(0, -1.19);
    ctx.quadraticCurveTo(-0.5, -0.88, -0.98, -0.72);
    ctx.lineTo(-0.98, 0);
    ctx.bezierCurveTo(-0.95, 0.6, -0.5, 0.95, 0, 1.17);
    ctx.bezierCurveTo(0.5, 0.95, 0.95, 0.6, 0.98, 0);
    ctx.lineTo(0.98, -0.72);
    ctx.quadraticCurveTo(0.5, -0.88, 0, -1.19);
    ctx.closePath();
  };
  const line = (a, b, color, width) => {
    ctx.strokeStyle = color; ctx.lineWidth = width;
    ctx.beginPath(); ctx.moveTo(...a); ctx.lineTo(...b); ctx.stroke();
  };

  let w = 0, h = 0, grid = null, start = 0, sparks = [];
  const spark = () => ({ i: (Math.random() * strands.length) | 0, t: 0, v: 0.004 + Math.random() * 0.006 });

  function resize() {
    const dpr = Math.min(devicePixelRatio || 1, 2);
    w = canvas.clientWidth; h = canvas.clientHeight;
    canvas.width = w * dpr; canvas.height = h * dpr;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    // one seamless tile of the pointy-top hexagon lattice, reused as a pattern
    const r = 26, tw = Math.sqrt(3) * r, th = 3 * r, tile = document.createElement("canvas");
    tile.width = tw; tile.height = th;
    const g = tile.getContext("2d");
    g.strokeStyle = COLOR.grid; g.lineWidth = 1;
    for (const [x, y] of [[0, 0], [tw, 0], [tw / 2, th / 2], [0, th], [tw, th]]) {
      g.beginPath(); hex(r, -90).forEach(([a, b]) => g.lineTo(x + a, y + b)); g.closePath(); g.stroke();
    }
    grid = ctx.createPattern(tile, "repeat");
  }

  function frame(now) {
    if (!start) start = now;
    const t = still ? 99 : (now - start) / 1000;
    ctx.setTransform(Math.min(devicePixelRatio || 1, 2), 0, 0, Math.min(devicePixelRatio || 1, 2), 0, 0);
    ctx.clearRect(0, 0, w, h);

    // background lattice, drifting slowly
    grid.setTransform(new DOMMatrix().translate((t * 6) % 45, (t * 3) % 78));
    ctx.globalAlpha = 0.5; ctx.fillStyle = grid; ctx.fillRect(0, 0, w, h);

    // the mark: right side on wide heroes, faint and centred behind the copy on narrow ones
    const wide = w > 960, S = wide ? Math.min(h * 0.34, w * 0.16) : h * 0.34;
    ctx.save();
    ctx.translate(wide ? w * 0.78 : w / 2, h / 2); ctx.scale(S, S);
    ctx.globalAlpha = wide ? 1 : 0.22;
    ctx.lineCap = ctx.lineJoin = "round";

    ctx.save(); shield(); ctx.clip();
    strands.forEach(([a, b, color], i) => {
      const p = Math.min(1, Math.max(0, (t - 0.2 - i * 0.07) / 0.6));
      if (!p) return;
      const end = lerp(a, b, p);
      line(a, end, COLOR.gap, 0.22);   // dark gap makes later strands pass over earlier ones
      line(a, end, color, 0.14);
    });
    ctx.fillStyle = COLOR.check;
    for (const s of sparks) {
      const [a, b] = strands[s.i];
      for (let k = 0; k < 6; k++) {
        ctx.globalAlpha = (wide ? 0.9 : 0.3) * (1 - k / 6);
        ctx.beginPath(); ctx.arc(...lerp(a, b, s.t - k * 0.025), 0.035, 0, 7); ctx.fill();
      }
      if (!still && (s.t += s.v) > 1.15) Object.assign(s, spark());
    }
    ctx.restore();
    ctx.globalAlpha = wide ? 1 : 0.22;

    const shieldP = Math.min(1, t / 1.6);
    shield(); ctx.setLineDash([7.2 * shieldP, 99]);
    ctx.strokeStyle = COLOR.gap; ctx.lineWidth = 0.2; ctx.stroke();
    ctx.strokeStyle = COLOR.under; ctx.lineWidth = 0.13; ctx.stroke();
    ctx.setLineDash([]);

    const c = Math.min(1, Math.max(0, (t - 2.2) / 0.5));
    if (c) {
      ctx.shadowColor = COLOR.check; ctx.shadowBlur = S * (0.12 + 0.06 * Math.sin(t * 2));
      ctx.strokeStyle = COLOR.check; ctx.lineWidth = 0.11;
      ctx.beginPath(); ctx.moveTo(...check[0]);
      ctx.lineTo(...lerp(check[0], check[1], Math.min(1, c * 2)));
      if (c > 0.5) ctx.lineTo(...lerp(check[1], check[2], (c - 0.5) * 2));
      ctx.stroke();
    }
    ctx.restore();

    if (t > 2.7 && sparks.length < 10) sparks.push(spark());
    // rAF already pauses in background tabs
    // ponytail: keeps animating when scrolled past; add an IntersectionObserver if it costs anything
    if (!still) requestAnimationFrame(frame);
    else if (!sparks.length) { sparks = Array.from({ length: 8 }, () => ({ ...spark(), t: Math.random() })); requestAnimationFrame(frame); }
  }

  addEventListener("resize", () => { resize(); if (still) requestAnimationFrame(frame); });
  resize();
  requestAnimationFrame(frame);
})();
