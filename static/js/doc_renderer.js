/* Zero-XSS structured JSON document renderer + lightbox + celebration effects */

(function (global) {
  function isSafeMediaSrc(src) {
    return typeof src === "string" && src.startsWith("/api/media/");
  }

  function safeToken(val, fallback) {
    return typeof val === "string" && /^[a-z0-9_]+$/.test(val) ? val : fallback;
  }

  function openLightbox(src, caption) {
    if (!isSafeMediaSrc(src)) return;
    const lb = document.getElementById("lightbox");
    const img = document.getElementById("lightboxImg");
    const cap = document.getElementById("lightboxCaption");
    if (!lb || !img) return;
    img.src = src;
    if (cap) cap.textContent = caption || "";
    lb.style.display = "flex";
  }

  function initLightbox() {
    const lb = document.getElementById("lightbox");
    const closeBtn = document.getElementById("lightboxClose");
    if (!lb) return;
    const close = () => {
      lb.style.display = "none";
    };
    if (closeBtn) closeBtn.addEventListener("click", close);
    lb.addEventListener("click", (e) => {
      if (e.target === lb) close();
    });
  }

  function playEffect(effect) {
    const canvas = document.getElementById("fxCanvas");
    if (!canvas || effect === "none") return;
    const ctx = canvas.getContext("2d");
    canvas.width = window.innerWidth;
    canvas.height = window.innerHeight;

    const colors =
      effect === "sparkle"
        ? ["#fde68a", "#fef08a", "#ffffff", "#93c5fd"]
        : ["#f43f5e", "#3b82f6", "#f59e0b", "#10b981", "#ec4899", "#a855f7"];

    const count = effect === "envelope" ? 40 : 85;
    const particles = Array.from({ length: count }, () => ({
      x: Math.random() * canvas.width,
      y: effect === "sparkle" ? Math.random() * canvas.height * 0.6 : -20 - Math.random() * 140,
      vx: (Math.random() - 0.5) * 4.2,
      vy: effect === "sparkle" ? (Math.random() - 0.5) * 2.2 : 2.5 + Math.random() * 4.5,
      size: 5 + Math.random() * 6,
      rot: Math.random() * Math.PI * 2,
      vrot: (Math.random() - 0.5) * 0.2,
      color: colors[Math.floor(Math.random() * colors.length)],
      alpha: 1,
    }));

    let frame = 0;
    const step = () => {
      frame++;
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      let alive = false;
      for (const p of particles) {
        p.x += p.vx;
        p.y += p.vy;
        if (effect !== "sparkle") p.vy += 0.08;
        p.rot += p.vrot;
        if (frame > 75) p.alpha = Math.max(0, p.alpha - 0.03);
        if (p.alpha > 0 && p.y < canvas.height + 30) alive = true;
        ctx.save();
        ctx.globalAlpha = p.alpha;
        ctx.translate(p.x, p.y);
        ctx.rotate(p.rot);
        ctx.fillStyle = p.color;
        if (effect === "sparkle") {
          ctx.fillRect(-p.size / 2, -1.5, p.size, 3);
          ctx.fillRect(-1.5, -p.size / 2, 3, p.size);
        } else {
          ctx.fillRect(-p.size / 2, -p.size / 4, p.size, p.size * 0.55);
        }
        ctx.restore();
      }
      if (alive && frame < 130) {
        requestAnimationFrame(step);
      } else {
        ctx.clearRect(0, 0, canvas.width, canvas.height);
      }
    };
    requestAnimationFrame(step);
  }

  function renderRichDocument(container, doc, opts = {}) {
    container.innerHTML = "";
    const paper = document.createElement("article");
    const theme = safeToken(doc.theme, "midnight");
    const font = safeToken(doc.font, "sans");
    paper.className = `doc-paper doc-theme-${theme} doc-font-${font}`;

    if (doc.title) {
      const h = document.createElement("h1");
      h.className = "doc-title";
      h.textContent = doc.title;
      paper.appendChild(h);
    }

    const blocks = Array.isArray(doc.blocks) ? doc.blocks : [];
    for (const blk of blocks) {
      if (blk.type === "heading") {
        const el = document.createElement(blk.level === 2 ? "h3" : "h2");
        el.className = blk.level === 2 ? "doc-h2" : "doc-h1";
        el.style.textAlign = blk.align || "left";
        el.textContent = blk.text || "";
        paper.appendChild(el);
      } else if (blk.type === "paragraph") {
        const p = document.createElement("p");
        p.className = "doc-p";
        p.style.textAlign = blk.align || "left";
        const runs = Array.isArray(blk.runs) ? blk.runs : [];
        if (runs.length === 0) {
          p.textContent = "\u00A0";
        } else {
          for (const run of runs) {
            const span = document.createElement("span");
            span.textContent = run.text || "";
            if (run.bold) span.style.fontWeight = "700";
            if (run.italic) span.style.fontStyle = "italic";
            const dec = [];
            if (run.underline) dec.push("underline");
            if (run.strike) dec.push("line-through");
            if (dec.length) span.style.textDecoration = dec.join(" ");
            if (run.color) span.style.color = run.color;
            if (run.highlight) {
              span.style.backgroundColor = run.highlight;
              span.style.padding = "1px 3px";
              span.style.borderRadius = "3px";
            }
            p.appendChild(span);
          }
        }
        paper.appendChild(p);
      } else if (blk.type === "image") {
        const src = blk.media_url || (blk.media_id ? `/api/media/${blk.media_id}` : "");
        if (!isSafeMediaSrc(src)) continue;
        const fig = document.createElement("figure");
        fig.className = `doc-figure w-${safeToken(blk.width, "full")}`;
        const img = document.createElement("img");
        img.src = src;
        img.alt = blk.caption || "Secret attachment";
        if (blk.rounded !== false) img.className = "rounded";
        img.addEventListener("click", () => openLightbox(src, blk.caption || ""));
        fig.appendChild(img);
        if (blk.caption) {
          const cap = document.createElement("figcaption");
          cap.className = "doc-figcaption";
          cap.textContent = blk.caption;
          fig.appendChild(cap);
        }
        paper.appendChild(fig);
      } else if (blk.type === "callout") {
        const box = document.createElement("div");
        box.className = `doc-callout tone-${safeToken(blk.tone, "info")}`;
        const em = document.createElement("span");
        em.className = "doc-callout-emoji";
        em.textContent = blk.emoji || "✨";
        const tx = document.createElement("div");
        tx.textContent = blk.text || "";
        box.appendChild(em);
        box.appendChild(tx);
        paper.appendChild(box);
      } else if (blk.type === "quote") {
        const bq = document.createElement("blockquote");
        bq.className = "doc-quote";
        const qtxt = document.createElement("div");
        qtxt.textContent = blk.text || "";
        bq.appendChild(qtxt);
        if (blk.author) {
          const auth = document.createElement("div");
          auth.className = "doc-quote-author";
          auth.textContent = `— ${blk.author}`;
          bq.appendChild(auth);
        }
        paper.appendChild(bq);
      } else if (blk.type === "checklist") {
        const wrap = document.createElement("div");
        wrap.className = "doc-checklist";
        for (const it of blk.items || []) {
          const row = document.createElement("div");
          row.className = `doc-check-item${it.checked ? " checked" : ""}`;
          const mark = document.createElement("span");
          mark.textContent = it.checked ? "☑" : "☐";
          const label = document.createElement("span");
          label.textContent = it.text || "";
          row.appendChild(mark);
          row.appendChild(label);
          wrap.appendChild(row);
        }
        paper.appendChild(wrap);
      } else if (blk.type === "divider") {
        const hr = document.createElement("hr");
        hr.className = "doc-divider";
        paper.appendChild(hr);
      }
    }

    Array.from(paper.children).forEach((el, i) => el.style.setProperty("--i", String(Math.min(i, 14))));
    container.appendChild(paper);
    if (opts.playEffect) {
      playEffect(doc.effect || "confetti");
    }
  }

  initLightbox();
  global.QRDocRenderer = { renderRichDocument, playEffect, openLightbox };
})(window);
