// Home-page hero: two families of diagonal threads that sway into a woven
// trellis, with sparks running along them. Plain 2D canvas, no dependencies.
(() => {
  const canvas = document.getElementById("gt-field");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const GAP = 56, STEP = 14, SWAY = 14;
  let w = 0, h = 0, sparks = [];

  // Point s pixels along thread k of family f (+1 rising, -1 falling), at time t.
  const at = (f, k, s, t) => [s, f * s + k + SWAY * Math.sin(s * 0.012 + k * 0.05 + t * f)];
  const threads = f => {
    const out = [];
    for (let k = f > 0 ? -w : 0; k <= (f > 0 ? h : w + h); k += GAP) out.push(k);
    return out;
  };
  const spark = () => {
    const f = Math.random() < 0.5 ? 1 : -1, ks = threads(f);
    return { f, k: ks[(Math.random() * ks.length) | 0], s: -40, v: 0.8 + Math.random() * 1.6 };
  };

  function resize() {
    const dpr = Math.min(devicePixelRatio || 1, 2);
    w = canvas.clientWidth; h = canvas.clientHeight;
    canvas.width = w * dpr; canvas.height = h * dpr;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    // ponytail: spark count fixed by area; tune if it looks busy on wide screens
    sparks = Array.from({ length: Math.round((w * h) / 30000) }, spark);
    sparks.forEach(p => (p.s = Math.random() * w));
  }

  function draw(ms) {
    const t = ms / 1400, color = getComputedStyle(canvas).color;
    ctx.clearRect(0, 0, w, h);
    ctx.strokeStyle = color; ctx.fillStyle = color; ctx.lineWidth = 1;
    for (const f of [1, -1]) {
      ctx.globalAlpha = f > 0 ? 0.3 : 0.2;
      for (const k of threads(f)) {
        ctx.beginPath();
        for (let s = 0; s <= w + STEP; s += STEP) ctx.lineTo(...at(f, k, s, t));
        ctx.stroke();
      }
    }
    for (const p of sparks) {
      for (let i = 0; i < 8; i++) {
        ctx.globalAlpha = 0.9 * (1 - i / 8);
        ctx.beginPath(); ctx.arc(...at(p.f, p.k, p.s - i * 5, t), 1.8 - i * 0.18, 0, 7); ctx.fill();
      }
      if (!still && (p.s += p.v) > w + 40) Object.assign(p, spark());
    }
    ctx.globalAlpha = 1;
    // rAF already pauses in background tabs
    if (!still) requestAnimationFrame(draw);
  }

  addEventListener("resize", resize);
  resize();
  requestAnimationFrame(draw);
})();
