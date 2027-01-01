// Home-page hero: synthetic strings cross the GuardTrellis mark and leave
// allowed, redacted to [PII], or blocked, mirroring the PIIScanner (redact) and
// SecretScanner (block) defaults. Every string is fake and every verdict is
// scripted here, not computed by the SDK.
(() => {
  const TOKENS = [
    { text: "Summarise the Q3 notes", verdict: "allow", code: "no findings", scanner: "Guard(...)", doc: "quickstart/" },
    { text: "Translate this to French", verdict: "allow", code: "no findings", scanner: "Guard(...)", doc: "quickstart/" },
    { text: "What is the refund policy?", verdict: "allow", code: "no findings", scanner: "Guard(...)", doc: "quickstart/" },
    { text: "Contact ada@example.com", out: "Contact [PII]", verdict: "redact", code: "pii_email", scanner: "PIIScanner()", doc: "quickstart/" },
    { text: "Call +447700900123", out: "Call [PII]", verdict: "redact", code: "pii_phone", scanner: "PIIScanner()", doc: "api/#pii-phone-modes" },
    { text: "Call +44 7700 900123", out: "Call [PII]", verdict: "redact", code: "pii_phone", scanner: 'PIIScanner(phone_mode="formatted")', doc: "formatted_phone/" },
    { text: "SSN 123-45-6789", out: "SSN [PII]", verdict: "redact", code: "pii_ssn", scanner: "PIIScanner()", doc: "quickstart/" },
    { text: "sk_test_4eC39HqLyjWD…", verdict: "block", code: "secret_stripe_secret_test", scanner: "SecretScanner(stripe_keys=True)", doc: "stripe_keys/" },
    { text: "postgresql://app:•••@db/prod", verdict: "block", code: "secret_postgresql_uri", scanner: "SecretScanner(connection_strings=True)", doc: "connection_strings/" },
    { text: "AKIAIOSFODNN7EXAMPLE", verdict: "block", code: "secret_aws_access_key_id", scanner: "SecretScanner()", doc: "quickstart/" },
    { text: "-----BEGIN PRIVATE KEY-----", verdict: "block", code: "secret_private_key", scanner: "SecretScanner()", doc: "quickstart/" },
  ];
  const LABEL = { allow: "allowed", redact: "redacted", block: "blocked" };
  const EASE = "cubic-bezier(.2,.7,.2,1)";
  let teardown = null;

  function mount() {
    teardown?.();
    teardown = null;
    const stage = document.querySelector(".gt-stage");
    if (!stage) return;
    const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
    const mark = stage.querySelector(".gt-stage__mark");
    const counts = { checked: 0, redacted: 0, blocked: 0 };
    const show = () => Object.entries(counts).forEach(([k, v]) => (stage.querySelector(`[data-k="${k}"]`).textContent = v));
    let deck = [], timer = 0;

    fetch(new URL("assets/guardtrellis-mark.svg", location.href))
      .then(r => r.text())
      .then(svg => (mark.innerHTML = svg)); // same-origin asset from this repo

    const chipFor = t => {
      const chip = document.createElement("a");
      chip.className = "gt-chip";
      chip.href = t.doc;
      chip.tabIndex = -1;
      chip.innerHTML = '<span class="gt-chip__text"></span><span class="gt-chip__verdict"></span>' +
        '<span class="gt-tip"><b></b><code></code><em>docs →</em></span>';
      chip.querySelector(".gt-chip__text").textContent = t.text;
      chip.querySelector(".gt-tip b").textContent = t.code;
      chip.querySelector(".gt-tip code").textContent = t.scanner;
      // hover pauses this chip so the tooltip can be read and clicked
      chip.addEventListener("mouseenter", () => chip.getAnimations().forEach(a => a.pause()));
      chip.addEventListener("mouseleave", () => chip.getAnimations().forEach(a => a.play()));
      stage.append(chip);
      return chip;
    };
    const resolve = (chip, t) => {
      chip.classList.add(`is-${t.verdict}`);
      chip.querySelector(".gt-chip__verdict").textContent = t.verdict === "allow" ? "allowed" : `${LABEL[t.verdict]} · ${t.code}`;
      if (t.out) chip.querySelector(".gt-chip__text").textContent = t.out;
    };

    if (still) {
      // one settled chip per verdict, stacked over the mark
      stage.classList.add("is-still");
      ["allow", "redact", "block"].forEach((v, i) => {
        const t = TOKENS.find(x => x.verdict === v), chip = chipFor(t);
        resolve(chip, t);
        chip.style.transform = `translate(${stage.clientWidth / 2 - chip.offsetWidth / 2}px, ${(i - 1) * 64}px)`;
      });
      Object.assign(counts, { checked: 3, redacted: 1, blocked: 1 });
      show();
      return;
    }

    async function run(t) {
      const chip = chipFor(t);
      const mid = stage.clientWidth / 2 - chip.offsetWidth / 2;
      const at = x => `translateX(${x}px)`;
      const go = (frames, ms) => chip.animate(frames, { duration: ms, easing: EASE, fill: "forwards" }).finished;
      try {
        await go([{ transform: at(-chip.offsetWidth), opacity: 0 }, { opacity: 1, offset: 0.35 }, { transform: at(mid), opacity: 1 }], 1400);
        chip.classList.add("is-scanning");
        await go([{ transform: at(mid) }, { transform: at(mid) }], 320); // an animation, so hover pauses it too
        chip.classList.remove("is-scanning");
        resolve(chip, t);
        counts.checked++;
        if (t.verdict !== "allow") counts[LABEL[t.verdict]]++;
        show();
        mark.classList.remove("hit-allow", "hit-redact", "hit-block");
        void mark.offsetWidth; // restart the flash
        mark.classList.add(`hit-${t.verdict}`);
        if (t.verdict === "block") {
          await go([{ transform: at(mid), opacity: 1 }, { transform: at(mid), opacity: 1, offset: 0.7 }, { transform: at(mid), opacity: 0 }], 1300);
        } else {
          await go([{ transform: at(mid), opacity: 1 }, { transform: at(mid), opacity: 1, offset: 0.3 }, { transform: at(stage.clientWidth), opacity: 0 }], 2000);
        }
      } catch {
        // cancelled by teardown
      }
      chip.remove();
    }
    const next = () => {
      if (!deck.length) deck = TOKENS.slice().sort(() => Math.random() - 0.5);
      return deck.pop();
    };
    const tick = () => document.hidden || run(next());
    const start = setTimeout(() => { tick(); timer = setInterval(tick, 2300); }, 1300);
    teardown = () => {
      clearTimeout(start);
      clearInterval(timer);
      stage.getAnimations({ subtree: true }).forEach(a => a.cancel());
    };
  }

  // Zensical swaps pages without reloading (navigation.instant); document$ fires on each page.
  if (window.document$) window.document$.subscribe(mount);
  else mount();
})();
