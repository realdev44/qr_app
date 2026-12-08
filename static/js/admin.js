/* Hidden /admin Google-Docs-Style Secret QR Studio */

(function () {
  const toastHost = document.getElementById("toastHost");

  const loginView = document.getElementById("loginView");
  const studioView = document.getElementById("studioView");
  const loginForm = document.getElementById("loginForm");
  const loginPassword = document.getElementById("loginPassword");
  const togglePwBtn = document.getElementById("togglePwBtn");
  const loginError = document.getElementById("loginError");
  const logoutBtn = document.getElementById("logoutBtn");

  const saveStatePill = document.getElementById("saveStatePill");
  const msgCount = document.getElementById("msgCount");
  const newMsgBtn = document.getElementById("newMsgBtn");
  const searchInput = document.getElementById("searchInput");
  const msgList = document.getElementById("msgList");

  const docTheme = document.getElementById("docTheme");
  const docFont = document.getElementById("docFont");
  const docEffect = document.getElementById("docEffect");
  const docCanvas = document.getElementById("docCanvas");
  const docTitle = document.getElementById("docTitle");
  const blocksContainer = document.getElementById("blocksContainer");
  const docImgUpload = document.getElementById("docImgUpload");

  const foreColorPicker = document.getElementById("foreColorPicker");
  const hiliteColorPicker = document.getElementById("hiliteColorPicker");
  const clearFmtBtn = document.getElementById("clearFmtBtn");

  const paletteGrid = document.getElementById("paletteGrid");
  const qrPalette = document.getElementById("qrPalette");
  const qrPublicUrl = document.getElementById("qrPublicUrl");
  const qrMaxScansPreset = document.getElementById("qrMaxScansPreset");
  const qrMaxScansCustom = document.getElementById("qrMaxScansCustom");
  const qrExpiryPreset = document.getElementById("qrExpiryPreset");
  const expiryHint = document.getElementById("expiryHint");
  const qrPinInput = document.getElementById("qrPinInput");
  const clearPinWrap = document.getElementById("clearPinWrap");
  const clearPinCheck = document.getElementById("clearPinCheck");
  const qrRevokedCheck = document.getElementById("qrRevokedCheck");
  const deleteMsgBtn = document.getElementById("deleteMsgBtn");

  const qrPreviewBox = document.getElementById("qrPreviewBox");
  const qrPreviewImg = document.getElementById("qrPreviewImg");
  const qrPreviewEmpty = document.getElementById("qrPreviewEmpty");
  const qrKeyDisplay = document.getElementById("qrKeyDisplay");
  const qrStats = document.getElementById("qrStats");
  const msgLogsBtn = document.getElementById("msgLogsBtn");
  const dlPngBtn = document.getElementById("dlPngBtn");
  const dlSvgBtn = document.getElementById("dlSvgBtn");
  const copyPngBtn = document.getElementById("copyPngBtn");

  const saveBtn = document.getElementById("saveBtn");
  const saveBtnLabel = saveBtn.querySelector("span");
  const logsBtn = document.getElementById("logsBtn");
  const previewBtn = document.getElementById("previewBtn");
  const previewModal = document.getElementById("previewModal");
  const closePreviewBtn = document.getElementById("closePreviewBtn");
  const previewStage = document.getElementById("previewStage");

  const logsModal = document.getElementById("logsModal");
  const closeLogsBtn = document.getElementById("closeLogsBtn");
  const logsProxyBadge = document.getElementById("logsProxyBadge");
  const logsRefreshBtn = document.getElementById("logsRefreshBtn");
  const logsExportBtn = document.getElementById("logsExportBtn");
  const logsClearBtn = document.getElementById("logsClearBtn");
  const logsMsgFilter = document.getElementById("logsMsgFilter");
  const logsDaysFilter = document.getElementById("logsDaysFilter");
  const logsEventFilter = document.getElementById("logsEventFilter");
  const logsSearchInput = document.getElementById("logsSearchInput");
  const logsIpChip = document.getElementById("logsIpChip");
  const logsIpChipVal = document.getElementById("logsIpChipVal");
  const logsClearIpBtn = document.getElementById("logsClearIpBtn");
  const logsSummaryGrid = document.getElementById("logsSummaryGrid");
  const logsTabVisitors = document.getElementById("logsTabVisitors");
  const logsTabEvents = document.getElementById("logsTabEvents");
  const logsVisitorsWrap = document.getElementById("logsVisitorsWrap");
  const logsEventsWrap = document.getElementById("logsEventsWrap");
  const logsVisitorsBody = document.getElementById("logsVisitorsBody");
  const logsEventsBody = document.getElementById("logsEventsBody");

  let logsActiveTab = "visitors";
  let logsFilterIp = "";
  let logsSearchTimer = null;

  const BLOCK_LABELS = {
    paragraph: "Text",
    heading: "Heading",
    image: "Image",
    callout: "Note",
    quote: "Quote",
    checklist: "Checklist",
    divider: "Divider",
  };

  let defaultPublicUrl = "https://scan.poopmaster.org";
  let palettesList = [];
  let paletteMap = new Map();
  let allMessages = [];
  let currentId = null;
  let currentSignedKey = "";
  let blocksState = [];
  let activeEditable = null;

  // -------------------------------------------------------------------------
  // Toasts & Save Pill
  // -------------------------------------------------------------------------
  function showToast(message, type = "info") {
    if (!toastHost) return;
    const toast = document.createElement("div");
    toast.className = `toast ${type}`;

    const ico = document.createElement("span");
    ico.className = "toast-icon";
    ico.textContent = type === "success" ? "✓" : type === "error" ? "!" : "i";

    const txt = document.createElement("span");
    txt.textContent = message;

    toast.appendChild(ico);
    toast.appendChild(txt);
    toastHost.appendChild(toast);

    setTimeout(() => {
      toast.classList.add("leaving");
      setTimeout(() => toast.remove(), 220);
    }, 3100);
  }

  function setSavePill(text, cls = "") {
    saveStatePill.textContent = text;
    saveStatePill.className = cls ? `pill ${cls}` : "pill";
  }

  function markDirty() {
    setSavePill(currentId ? "Unsaved changes" : "Unsaved draft", "dirty");
  }

  async function apiFetch(url, opts = {}) {
    const headers = new Headers(opts.headers || {});
    headers.set("X-Requested-With", "fetch");
    if (opts.body && !(opts.body instanceof FormData) && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }
    const resp = await fetch(url, { ...opts, headers });
    const data = await resp.json().catch(() => ({}));
    if (resp.status === 401 && url !== "/api/admin/login") {
      showLogin();
      throw new Error("Session expired");
    }
    if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    return data;
  }

  // -------------------------------------------------------------------------
  // Auth Views
  // -------------------------------------------------------------------------
  function showLogin() {
    studioView.style.display = "none";
    loginView.style.display = "flex";
    loginPassword.type = "password";
    togglePwBtn.textContent = "Show";
    togglePwBtn.setAttribute("aria-label", "Show password");
    loginPassword.focus();
  }

  togglePwBtn.addEventListener("click", () => {
    const hidden = loginPassword.type === "password";
    loginPassword.type = hidden ? "text" : "password";
    togglePwBtn.textContent = hidden ? "Hide" : "Show";
    togglePwBtn.setAttribute("aria-label", hidden ? "Hide password" : "Show password");
    loginPassword.focus();
  });

  function renderPalettePicker() {
    paletteGrid.innerHTML = "";
    qrPalette.innerHTML = "";

    for (const p of palettesList) {
      const opt = document.createElement("option");
      opt.value = p.id;
      opt.textContent = p.label;
      qrPalette.appendChild(opt);

      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "pal-opt";
      btn.dataset.paletteId = p.id;

      const swatch = document.createElement("span");
      swatch.className = "pal-swatch";
      for (const hex of p.swatches || []) {
        const dot = document.createElement("i");
        dot.style.background = hex;
        swatch.appendChild(dot);
      }

      const [rawTitle, rawMeta] = String(p.label || p.id).split(" (");
      const textWrap = document.createElement("span");
      textWrap.className = "pal-text";
      const strong = document.createElement("strong");
      strong.textContent = rawTitle;
      const small = document.createElement("small");
      small.textContent = rawMeta ? rawMeta.replace(/\)$/, "") : "";
      textWrap.appendChild(strong);
      if (small.textContent) textWrap.appendChild(small);

      btn.appendChild(swatch);
      btn.appendChild(textWrap);
      btn.addEventListener("click", () => {
        qrPalette.value = p.id;
        syncPaletteSelection();
        markDirty();
      });
      paletteGrid.appendChild(btn);
    }
    syncPaletteSelection();
  }

  function syncPaletteSelection() {
    const val = qrPalette.value || (palettesList[0] && palettesList[0].id) || "sweet_crimson_cobalt";
    qrPalette.value = val;
    paletteGrid.querySelectorAll(".pal-opt").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.paletteId === val);
    });
  }

  function showStudio(sessionInfo) {
    loginView.style.display = "none";
    studioView.style.display = "flex";
    defaultPublicUrl = sessionInfo.public_url || defaultPublicUrl;
    if (Array.isArray(sessionInfo.palettes) && palettesList.length === 0) {
      palettesList = sessionInfo.palettes;
      paletteMap = new Map(palettesList.map((p) => [p.id, p]));
      renderPalettePicker();
    }
    loadMessagesList().then(() => {
      if (!currentId) startNewDraft();
    });
  }

  loginForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    loginError.style.display = "none";
    loginError.classList.remove("shake");
    try {
      const data = await apiFetch("/api/admin/login", {
        method: "POST",
        body: JSON.stringify({ password: loginPassword.value }),
      });
      loginPassword.value = "";
      showStudio(data);
    } catch (err) {
      loginError.textContent = err.message;
      loginError.style.display = "block";
      void loginError.offsetWidth;
      loginError.classList.add("shake");
    }
  });

  logoutBtn.addEventListener("click", async () => {
    await apiFetch("/api/admin/logout", { method: "POST" }).catch(() => {});
    currentId = null;
    currentSignedKey = "";
    showLogin();
  });

  // -------------------------------------------------------------------------
  // Rich-Text Paragraph Runs <-> DOM Serialization (Zero XSS)
  // -------------------------------------------------------------------------
  function rgbToHex(cssColor) {
    if (!cssColor) return "";
    if (cssColor.startsWith("#") && cssColor.length === 7) return cssColor.toLowerCase();
    const m = cssColor.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)/);
    if (!m) return "";
    return "#" + [m[1], m[2], m[3]].map((x) => Number(x).toString(16).padStart(2, "0")).join("");
  }

  function extractRunsFromEditable(root) {
    const runs = [];
    const walk = (node, style) => {
      if (node.nodeType === Node.TEXT_NODE) {
        const txt = node.nodeValue || "";
        if (txt) runs.push({ text: txt, ...style });
        return;
      }
      if (node.nodeType !== Node.ELEMENT_NODE) return;
      const tag = node.tagName.toLowerCase();
      if (tag === "br") {
        runs.push({ text: "\n", bold: false, italic: false, underline: false, strike: false, color: "", highlight: "" });
        return;
      }
      const next = { ...style };
      if (tag === "b" || tag === "strong") next.bold = true;
      if (tag === "i" || tag === "em") next.italic = true;
      if (tag === "u") next.underline = true;
      if (tag === "s" || tag === "strike" || tag === "del") next.strike = true;
      if (tag === "font" && node.getAttribute("color")) next.color = rgbToHex(node.getAttribute("color"));
      if (node.style) {
        const fw = node.style.fontWeight;
        if (fw === "bold" || Number(fw) >= 600) next.bold = true;
        if (node.style.fontStyle === "italic") next.italic = true;
        const td = node.style.textDecoration || node.style.textDecorationLine || "";
        if (td.includes("underline")) next.underline = true;
        if (td.includes("line-through")) next.strike = true;
        if (node.style.color) next.color = rgbToHex(node.style.color);
        if (node.style.backgroundColor && node.style.backgroundColor !== "transparent") {
          next.highlight = rgbToHex(node.style.backgroundColor);
        }
      }
      const isBlockBreak = (tag === "div" || tag === "p") && node !== root && runs.length > 0;
      if (isBlockBreak && !runs[runs.length - 1].text.endsWith("\n")) {
        runs.push({ text: "\n", bold: false, italic: false, underline: false, strike: false, color: "", highlight: "" });
      }
      for (const child of node.childNodes) walk(child, next);
    };
    walk(root, { bold: false, italic: false, underline: false, strike: false, color: "", highlight: "" });
    return runs;
  }

  function hydrateRunsToEditable(el, runs) {
    el.innerHTML = "";
    for (const run of runs || []) {
      const parts = String(run.text || "").split("\n");
      parts.forEach((part, idx) => {
        if (idx > 0) el.appendChild(document.createElement("br"));
        if (!part) return;
        const span = document.createElement("span");
        span.textContent = part;
        if (run.bold) span.style.fontWeight = "700";
        if (run.italic) span.style.fontStyle = "italic";
        const dec = [];
        if (run.underline) dec.push("underline");
        if (run.strike) dec.push("line-through");
        if (dec.length) span.style.textDecoration = dec.join(" ");
        if (run.color) span.style.color = run.color;
        if (run.highlight) span.style.backgroundColor = run.highlight;
        el.appendChild(span);
      });
    }
  }

  function syncBlocksFromDOM() {
    const rows = Array.from(blocksContainer.querySelectorAll(".block-row"));
    rows.forEach((row, idx) => {
      const blk = blocksState[idx];
      if (!blk) return;
      if (blk.type === "paragraph") {
        const ed = row.querySelector(".rich-editable");
        if (ed) blk.runs = extractRunsFromEditable(ed);
      } else if (blk.type === "heading") {
        blk.text = row.querySelector(".blk-input")?.value || "";
      } else if (blk.type === "image") {
        blk.caption = row.querySelector(".img-caption-input")?.value || "";
      } else if (blk.type === "callout") {
        blk.emoji = row.querySelector(".callout-emoji-input")?.value || "✨";
        blk.text = row.querySelector(".blk-textarea")?.value || "";
      } else if (blk.type === "quote") {
        blk.text = row.querySelector(".blk-textarea")?.value || "";
        blk.author = row.querySelector(".quote-author-input")?.value || "";
      }
    });
  }

  // -------------------------------------------------------------------------
  // Block Editor Rendering
  // -------------------------------------------------------------------------
  function applyDocVisualClasses() {
    docCanvas.className = `doc-editor-sheet doc-theme-${docTheme.value} doc-font-${docFont.value}`;
  }

  docTitle.addEventListener("input", markDirty);
  docTheme.addEventListener("change", () => {
    applyDocVisualClasses();
    markDirty();
  });
  docFont.addEventListener("change", () => {
    applyDocVisualClasses();
    markDirty();
  });
  docEffect.addEventListener("change", markDirty);

  function refreshAlignButtons() {
    const currentAlign = activeEditable?.blk?.align || "";
    document.querySelectorAll(".tool-btn[data-align]").forEach((btn) => {
      btn.classList.toggle("on", Boolean(currentAlign) && btn.dataset.align === currentAlign);
    });
  }

  function refreshFormatButtons() {
    const insideDoc = blocksContainer.contains(document.activeElement);
    document.querySelectorAll(".tool-btn[data-cmd]").forEach((btn) => {
      let active = false;
      if (insideDoc) {
        try {
          active = document.queryCommandState(btn.dataset.cmd);
        } catch {
          active = false;
        }
      }
      btn.classList.toggle("on", Boolean(active));
    });
  }

  document.addEventListener("selectionchange", refreshFormatButtons);

  function renderBlocks(focusIdx = null) {
    blocksContainer.innerHTML = "";

    if (blocksState.length === 0) {
      const empty = document.createElement("div");
      empty.className = "blocks-empty";
      empty.textContent = "This page is empty — choose a block below to start writing.";
      blocksContainer.appendChild(empty);
      return;
    }

    blocksState.forEach((blk, idx) => {
      const row = document.createElement("div");
      row.className = `block-row block-${blk.type}`;
      if (blk.type === "callout") {
        row.dataset.tone = blk.tone || "info";
      }

      const ctrls = document.createElement("div");
      ctrls.className = "block-controls";

      const tag = document.createElement("span");
      tag.className = "blk-type";
      tag.textContent = BLOCK_LABELS[blk.type] || blk.type;
      ctrls.appendChild(tag);

      const mkBtn = (label, cls, fn, title) => {
        const b = document.createElement("button");
        b.type = "button";
        b.className = `blk-ctrl-btn ${cls || ""}`.trim();
        b.textContent = label;
        if (title) b.title = title;
        b.addEventListener("click", () => {
          syncBlocksFromDOM();
          fn();
          markDirty();
        });
        return b;
      };

      if (idx > 0) {
        ctrls.appendChild(
          mkBtn(
            "↑",
            "",
            () => {
              [blocksState[idx - 1], blocksState[idx]] = [blocksState[idx], blocksState[idx - 1]];
              renderBlocks();
            },
            "Move block up"
          )
        );
      }
      if (idx < blocksState.length - 1) {
        ctrls.appendChild(
          mkBtn(
            "↓",
            "",
            () => {
              [blocksState[idx + 1], blocksState[idx]] = [blocksState[idx], blocksState[idx + 1]];
              renderBlocks();
            },
            "Move block down"
          )
        );
      }
      ctrls.appendChild(
        mkBtn(
          "Delete",
          "del",
          () => {
            blocksState.splice(idx, 1);
            renderBlocks();
          },
          "Remove block"
        )
      );
      row.appendChild(ctrls);

      let focusTarget = null;

      if (blk.type === "paragraph") {
        const ed = document.createElement("div");
        ed.className = "rich-editable";
        ed.contentEditable = "true";
        ed.dataset.placeholder = "Write your message here… (select text & use toolbar above)";
        ed.style.textAlign = blk.align || "left";
        hydrateRunsToEditable(ed, blk.runs);
        ed.addEventListener("focus", () => {
          activeEditable = { el: ed, blk };
          refreshAlignButtons();
          refreshFormatButtons();
        });
        ed.addEventListener("input", markDirty);
        ed.addEventListener("paste", (e) => {
          const items = e.clipboardData?.items || [];
          for (const item of items) {
            if (item.type.startsWith("image/")) return;
          }
          e.preventDefault();
          const text = e.clipboardData?.getData("text/plain") || "";
          if (!document.execCommand("insertText", false, text)) {
            const sel = window.getSelection();
            if (sel && sel.rangeCount > 0) {
              const range = sel.getRangeAt(0);
              range.deleteContents();
              const node = document.createTextNode(text);
              range.insertNode(node);
              range.setStartAfter(node);
              range.collapse(true);
              sel.removeAllRanges();
              sel.addRange(range);
            }
          }
          markDirty();
        });
        row.appendChild(ed);
        focusTarget = ed;
      } else if (blk.type === "heading") {
        const bar = document.createElement("div");
        bar.className = "blk-inline";
        const sel = document.createElement("select");
        sel.className = "blk-select";
        sel.appendChild(new Option("Heading 1", "1"));
        sel.appendChild(new Option("Heading 2", "2"));
        sel.value = String(blk.level || 1);

        const inp = document.createElement("input");
        inp.type = "text";
        inp.className = "blk-input";
        inp.style.fontSize = blk.level === 2 ? "1.15rem" : "1.38rem";
        inp.style.textAlign = blk.align || "left";
        inp.placeholder = "Section heading…";
        inp.value = blk.text || "";
        inp.addEventListener("focus", () => {
          activeEditable = { el: inp, blk };
          refreshAlignButtons();
        });
        inp.addEventListener("input", markDirty);

        sel.addEventListener("change", () => {
          blk.level = Number(sel.value);
          inp.style.fontSize = blk.level === 2 ? "1.15rem" : "1.38rem";
          markDirty();
        });

        bar.appendChild(sel);
        row.appendChild(bar);
        row.appendChild(inp);
        focusTarget = inp;
      } else if (blk.type === "image") {
        const bar = document.createElement("div");
        bar.className = "blk-inline";

        const wSel = document.createElement("select");
        wSel.className = "blk-select";
        wSel.appendChild(new Option("Full width", "full"));
        wSel.appendChild(new Option("Medium", "medium"));
        wSel.appendChild(new Option("Small", "small"));
        wSel.value = blk.width || "full";

        const fig = document.createElement("figure");
        fig.className = `doc-figure w-${blk.width || "full"}`;
        const im = document.createElement("img");
        im.className = blk.rounded !== false ? "rounded" : "";
        im.src = blk.media_url || `/api/media/${blk.media_id}`;
        im.alt = blk.caption || "Uploaded image";
        im.style.cursor = "zoom-in";
        im.addEventListener("click", () => {
          if (window.QRDocRenderer) window.QRDocRenderer.openLightbox(im.src, blk.caption || "");
        });
        fig.appendChild(im);

        wSel.addEventListener("change", () => {
          blk.width = wSel.value;
          fig.className = `doc-figure w-${blk.width}`;
          markDirty();
        });

        const roundLabel = document.createElement("label");
        roundLabel.className = "blk-check-label";
        const roundCheck = document.createElement("input");
        roundCheck.type = "checkbox";
        roundCheck.checked = blk.rounded !== false;
        roundCheck.addEventListener("change", () => {
          blk.rounded = roundCheck.checked;
          im.classList.toggle("rounded", blk.rounded);
          markDirty();
        });
        roundLabel.appendChild(roundCheck);
        roundLabel.append("Rounded corners");

        bar.appendChild(wSel);
        bar.appendChild(roundLabel);
        row.appendChild(bar);
        row.appendChild(fig);

        const cap = document.createElement("input");
        cap.type = "text";
        cap.className = "blk-input img-caption-input";
        cap.placeholder = "Optional image caption…";
        cap.value = blk.caption || "";
        cap.addEventListener("input", markDirty);
        row.appendChild(cap);
        focusTarget = cap;
      } else if (blk.type === "callout") {
        const bar = document.createElement("div");
        bar.className = "blk-inline";

        const em = document.createElement("input");
        em.type = "text";
        em.className = "blk-input callout-emoji-input";
        em.maxLength = 4;
        em.value = blk.emoji || "✨";
        em.addEventListener("input", () => {
          blk.emoji = em.value;
          markDirty();
        });

        const tone = document.createElement("select");
        tone.className = "blk-select";
        tone.appendChild(new Option("Blue info", "info"));
        tone.appendChild(new Option("Pink love", "love"));
        tone.appendChild(new Option("Warm amber", "warn"));
        tone.appendChild(new Option("Mint green", "mint"));
        tone.value = blk.tone || "info";
        tone.addEventListener("change", () => {
          blk.tone = tone.value;
          row.dataset.tone = blk.tone;
          markDirty();
        });

        bar.appendChild(em);
        for (const preset of ["✨", "💌", "🎉", "🔥", "💡"]) {
          const eb = document.createElement("button");
          eb.type = "button";
          eb.className = "blk-inline-btn emoji";
          eb.textContent = preset;
          eb.title = `Use ${preset}`;
          eb.addEventListener("click", () => {
            em.value = preset;
            blk.emoji = preset;
            markDirty();
          });
          bar.appendChild(eb);
        }
        bar.appendChild(tone);
        row.appendChild(bar);

        const ta = document.createElement("textarea");
        ta.className = "blk-textarea";
        ta.placeholder = "Callout note text…";
        ta.value = blk.text || "";
        ta.addEventListener("input", markDirty);
        row.appendChild(ta);
        focusTarget = ta;
      } else if (blk.type === "quote") {
        const ta = document.createElement("textarea");
        ta.className = "blk-textarea";
        ta.placeholder = "Quote text…";
        ta.value = blk.text || "";
        ta.addEventListener("input", markDirty);
        row.appendChild(ta);

        const auth = document.createElement("input");
        auth.type = "text";
        auth.className = "blk-input quote-author-input";
        auth.style.marginTop = "6px";
        auth.placeholder = "Author / signature (optional)";
        auth.value = blk.author || "";
        auth.addEventListener("input", markDirty);
        row.appendChild(auth);
        focusTarget = ta;
      } else if (blk.type === "checklist") {
        const listWrap = document.createElement("div");
        listWrap.className = "check-list-edit";
        (blk.items || []).forEach((it, iIdx) => {
          const itemRow = document.createElement("div");
          itemRow.className = `check-item-edit${it.checked ? " checked" : ""}`;

          const cb = document.createElement("input");
          cb.type = "checkbox";
          cb.checked = Boolean(it.checked);
          cb.addEventListener("change", () => {
            it.checked = cb.checked;
            itemRow.classList.toggle("checked", it.checked);
            markDirty();
          });

          const tx = document.createElement("input");
          tx.type = "text";
          tx.className = "blk-input";
          tx.value = it.text || "";
          tx.placeholder = "Checklist item…";
          tx.addEventListener("input", () => {
            it.text = tx.value;
            markDirty();
          });

          const rm = mkBtn(
            "×",
            "del",
            () => {
              blk.items.splice(iIdx, 1);
              renderBlocks();
            },
            "Remove item"
          );

          itemRow.appendChild(cb);
          itemRow.appendChild(tx);
          itemRow.appendChild(rm);
          listWrap.appendChild(itemRow);
          if (!focusTarget) focusTarget = tx;
        });

        const addRow = document.createElement("div");
        addRow.style.marginTop = "6px";
        const addIt = document.createElement("button");
        addIt.type = "button";
        addIt.className = "blk-inline-btn";
        addIt.textContent = "+ Add item";
        addIt.addEventListener("click", () => {
          syncBlocksFromDOM();
          blk.items.push({ text: "", checked: false });
          renderBlocks(idx);
          markDirty();
        });
        addRow.appendChild(addIt);
        listWrap.appendChild(addRow);
        row.appendChild(listWrap);
      } else if (blk.type === "divider") {
        const hr = document.createElement("hr");
        hr.className = "doc-divider";
        row.appendChild(hr);
      }

      blocksContainer.appendChild(row);
      if (focusIdx === idx && focusTarget) {
        requestAnimationFrame(() => {
          focusTarget.focus();
          row.scrollIntoView({ behavior: "smooth", block: "nearest" });
        });
      }
    });
  }

  // Toolbar Formatting
  document.querySelectorAll(".tool-btn[data-cmd]").forEach((btn) => {
    btn.addEventListener("mousedown", (e) => e.preventDefault());
    btn.addEventListener("click", () => {
      document.execCommand(btn.dataset.cmd, false, null);
      refreshFormatButtons();
      markDirty();
    });
  });

  function syncColorSwatch(inputEl) {
    const label = inputEl.closest(".color-tool");
    if (label) label.style.setProperty("--swatch", inputEl.value);
  }
  syncColorSwatch(foreColorPicker);
  syncColorSwatch(hiliteColorPicker);

  foreColorPicker.addEventListener("input", (e) => {
    syncColorSwatch(e.target);
    document.execCommand("foreColor", false, e.target.value);
    markDirty();
  });
  hiliteColorPicker.addEventListener("input", (e) => {
    syncColorSwatch(e.target);
    document.execCommand("hiliteColor", false, e.target.value);
    markDirty();
  });
  clearFmtBtn.addEventListener("click", () => {
    document.execCommand("removeFormat", false, null);
    refreshFormatButtons();
    markDirty();
  });

  document.querySelectorAll(".tool-btn[data-align]").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (activeEditable && activeEditable.blk) {
        activeEditable.blk.align = btn.dataset.align;
        activeEditable.el.style.textAlign = btn.dataset.align;
        refreshAlignButtons();
        markDirty();
      }
    });
  });

  document.querySelectorAll(".tool-btn[data-add]").forEach((btn) => {
    btn.addEventListener("click", () => {
      syncBlocksFromDOM();
      const kind = btn.dataset.add;
      if (kind === "paragraph") blocksState.push({ type: "paragraph", align: "left", runs: [] });
      else if (kind === "heading") blocksState.push({ type: "heading", level: 1, align: "left", text: "" });
      else if (kind === "callout") blocksState.push({ type: "callout", emoji: "💌", tone: "love", text: "" });
      else if (kind === "quote") blocksState.push({ type: "quote", text: "", author: "" });
      else if (kind === "checklist") blocksState.push({ type: "checklist", items: [{ text: "", checked: false }] });
      else if (kind === "divider") blocksState.push({ type: "divider" });
      renderBlocks(blocksState.length - 1);
      markDirty();
    });
  });

  // -------------------------------------------------------------------------
  // Image Upload / Drop / Paste into Document
  // -------------------------------------------------------------------------
  async function uploadAndInsertImage(file) {
    if (!file || !file.type.startsWith("image/")) {
      showToast("Please choose an image file (PNG, JPEG, WebP, or GIF).", "error");
      return;
    }
    setSavePill("Uploading image…", "busy");
    const fd = new FormData();
    fd.append("file", file);
    try {
      const res = await apiFetch("/api/admin/upload", { method: "POST", body: fd });
      syncBlocksFromDOM();
      blocksState.push({
        type: "image",
        media_id: res.media_id,
        media_url: res.url,
        caption: "",
        width: "full",
        rounded: true,
      });
      renderBlocks(blocksState.length - 1);
      markDirty();
      showToast("Image added to document", "success");
    } catch (err) {
      showToast("Image upload failed: " + err.message, "error");
      setSavePill("Upload failed");
    }
  }

  docImgUpload.addEventListener("change", (e) => {
    if (e.target.files[0]) uploadAndInsertImage(e.target.files[0]);
    docImgUpload.value = "";
  });

  docCanvas.addEventListener("dragover", (e) => {
    e.preventDefault();
    docCanvas.classList.add("dragover");
  });
  docCanvas.addEventListener("dragleave", () => docCanvas.classList.remove("dragover"));
  docCanvas.addEventListener("drop", (e) => {
    e.preventDefault();
    docCanvas.classList.remove("dragover");
    const file = e.dataTransfer?.files?.[0];
    if (file) uploadAndInsertImage(file);
  });

  docCanvas.addEventListener("paste", (e) => {
    for (const item of e.clipboardData?.items || []) {
      if (item.type.startsWith("image/")) {
        e.preventDefault();
        uploadAndInsertImage(item.getAsFile());
        return;
      }
    }
  });

  // -------------------------------------------------------------------------
  // Security Panel Listeners & Helpers
  // -------------------------------------------------------------------------
  qrMaxScansPreset.addEventListener("change", () => {
    qrMaxScansCustom.style.display = qrMaxScansPreset.value === "custom" ? "" : "none";
    markDirty();
  });
  qrMaxScansCustom.addEventListener("input", markDirty);
  qrExpiryPreset.addEventListener("change", markDirty);
  qrPinInput.addEventListener("input", markDirty);
  clearPinCheck.addEventListener("change", markDirty);
  qrRevokedCheck.addEventListener("change", markDirty);
  qrPublicUrl.addEventListener("input", markDirty);

  qrPreviewImg.addEventListener("load", () => qrPreviewBox.classList.remove("loading"));
  qrPreviewImg.addEventListener("error", () => qrPreviewBox.classList.remove("loading"));

  qrKeyDisplay.addEventListener("click", async () => {
    if (!currentSignedKey) return;
    try {
      await navigator.clipboard.writeText(currentSignedKey);
      showToast(`Copied signed key ${currentSignedKey}`, "success");
    } catch {
      showToast("Could not access clipboard", "error");
    }
  });

  function formatExpiryHint(expiresAt) {
    if (!expiresAt) return "";
    const dt = new Date(expiresAt * 1000);
    const formatted = dt.toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
    return expiresAt * 1000 <= Date.now() ? `Expired ${formatted}` : `Expires ${formatted}`;
  }

  function formatQrStats(msg) {
    const parts = [];
    parts.push(msg.max_scans ? `${msg.scan_count}/${msg.max_scans} views` : `${msg.scan_count} view${msg.scan_count === 1 ? "" : "s"}`);
    if (msg.has_pin) parts.push("PIN locked");
    if (msg.revoked) parts.push("Revoked");
    else if (msg.expires_at && msg.expires_at * 1000 <= Date.now()) parts.push("Expired");
    else if (msg.max_scans && msg.scan_count >= msg.max_scans) parts.push("Burned");
    return parts.join(" · ");
  }

  // -------------------------------------------------------------------------
  // Save / Load / Delete / QR Preview
  // -------------------------------------------------------------------------
  function gatherDocument() {
    syncBlocksFromDOM();
    return {
      title: docTitle.value.trim() || "Secret Message",
      theme: docTheme.value,
      font: docFont.value,
      effect: docEffect.value,
      blocks: blocksState,
    };
  }

  function startNewDraft() {
    currentId = null;
    currentSignedKey = "";
    activeEditable = null;
    setSavePill("New draft");
    docTitle.value = "";
    docTheme.value = "midnight";
    docFont.value = "sans";
    docEffect.value = "confetti";
    applyDocVisualClasses();
    blocksState = [
      {
        type: "paragraph",
        align: "left",
        runs: [{ text: "Hey! Here is a secret message just for you.", bold: false, italic: false, underline: false, strike: false, color: "", highlight: "" }],
      },
    ];
    renderBlocks();

    qrPalette.value = (palettesList[0] && palettesList[0].id) || "sweet_crimson_cobalt";
    syncPaletteSelection();
    qrPublicUrl.value = defaultPublicUrl;
    qrMaxScansPreset.value = "";
    qrMaxScansCustom.value = "";
    qrMaxScansCustom.style.display = "none";
    qrExpiryPreset.value = "";
    expiryHint.textContent = "";
    qrPinInput.value = "";
    clearPinWrap.style.display = "none";
    clearPinCheck.checked = false;
    qrRevokedCheck.checked = false;
    deleteMsgBtn.style.display = "none";

    qrPreviewBox.classList.remove("loading");
    qrPreviewImg.style.display = "none";
    qrPreviewImg.removeAttribute("src");
    qrPreviewEmpty.style.display = "flex";
    qrKeyDisplay.style.display = "none";
    qrKeyDisplay.textContent = "";
    qrStats.textContent = "";
    msgLogsBtn.style.display = "none";
    dlPngBtn.disabled = true;
    dlSvgBtn.disabled = true;
    copyPngBtn.disabled = true;
    renderSidebarList();
  }

  function loadMessageIntoEditor(msg) {
    currentId = msg.id;
    currentSignedKey = msg.signed_key || "";
    activeEditable = null;
    setSavePill(`Saved · ${msg.scan_count} view${msg.scan_count === 1 ? "" : "s"}`, "saved");

    const doc = msg.doc || {};
    docTitle.value = doc.title || msg.title || "";
    docTheme.value = doc.theme || "midnight";
    docFont.value = doc.font || "sans";
    docEffect.value = doc.effect || "confetti";
    applyDocVisualClasses();
    blocksState = JSON.parse(JSON.stringify(doc.blocks || []));
    if (blocksState.length === 0) blocksState = [{ type: "paragraph", align: "left", runs: [] }];
    renderBlocks();

    qrPalette.value = msg.palette || "sweet_crimson_cobalt";
    syncPaletteSelection();
    qrPublicUrl.value = msg.public_url || defaultPublicUrl;

    if (msg.max_scans === null || msg.max_scans === undefined) {
      qrMaxScansPreset.value = "";
      qrMaxScansCustom.style.display = "none";
    } else if (["1", "3", "5"].includes(String(msg.max_scans))) {
      qrMaxScansPreset.value = String(msg.max_scans);
      qrMaxScansCustom.style.display = "none";
    } else {
      qrMaxScansPreset.value = "custom";
      qrMaxScansCustom.value = String(msg.max_scans);
      qrMaxScansCustom.style.display = "";
    }

    qrExpiryPreset.value = "";
    expiryHint.textContent = formatExpiryHint(msg.expires_at);
    qrPinInput.value = "";
    clearPinWrap.style.display = msg.has_pin ? "flex" : "none";
    clearPinCheck.checked = false;
    qrRevokedCheck.checked = Boolean(msg.revoked);
    deleteMsgBtn.style.display = "inline-flex";

    const ts = Date.now();
    qrPreviewBox.classList.add("loading");
    qrPreviewImg.style.display = "block";
    qrPreviewEmpty.style.display = "none";
    qrPreviewImg.src = `/api/admin/messages/${msg.id}/qr.png?t=${ts}`;

    qrKeyDisplay.textContent = currentSignedKey;
    qrKeyDisplay.style.display = "flex";
    qrStats.textContent = formatQrStats(msg);
    msgLogsBtn.style.display = "inline-flex";

    dlPngBtn.disabled = false;
    dlSvgBtn.disabled = false;
    copyPngBtn.disabled = false;
    renderSidebarList();
  }

  async function loadMessagesList() {
    const data = await apiFetch("/api/admin/messages");
    allMessages = data.messages || [];
    renderSidebarList();
  }

  function renderSidebarList() {
    const q = searchInput.value.trim().toLowerCase();
    msgCount.textContent = String(allMessages.length);
    msgList.innerHTML = "";
    const now = Math.floor(Date.now() / 1000);

    const filtered = allMessages.filter((m) => !q || m.title.toLowerCase().includes(q) || m.signed_key.toLowerCase().includes(q));
    if (filtered.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-list";
      const ico = document.createElement("div");
      ico.className = "empty-ico";
      ico.textContent = q ? "🔍" : "✉️";
      const strong = document.createElement("strong");
      strong.textContent = q ? "No matching messages" : "No secret messages yet";
      const sub = document.createElement("span");
      sub.textContent = q ? "Try another title or signed key." : "Write on the page and hit Save & generate QR.";
      empty.appendChild(ico);
      empty.appendChild(strong);
      empty.appendChild(sub);
      msgList.appendChild(empty);
      return;
    }

    for (const m of filtered) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `msg-item${m.id === currentId ? " active" : ""}`;

      const top = document.createElement("div");
      top.className = "msg-item-top";

      const sw = document.createElement("span");
      sw.className = "msg-swatch";
      const pal = paletteMap.get(m.palette);
      const colors = pal?.swatches || ["#eee", "#dde", "#841018", "#0c2e94"];
      const c1 = document.createElement("i");
      c1.style.background = colors[2] || "#841018";
      const c2 = document.createElement("i");
      c2.style.background = colors[3] || "#0c2e94";
      sw.appendChild(c1);
      sw.appendChild(c2);

      const titleEl = document.createElement("span");
      titleEl.className = "msg-item-title";
      titleEl.textContent = m.title;

      top.appendChild(sw);
      top.appendChild(titleEl);

      const metaEl = document.createElement("div");
      metaEl.className = "msg-item-meta";

      const scanTxt = document.createElement("span");
      scanTxt.textContent = m.max_scans ? `${m.scan_count}/${m.max_scans} views` : `${m.scan_count} view${m.scan_count === 1 ? "" : "s"}`;

      const status = document.createElement("span");
      let statusLabel = "Active";
      let cls = "on";
      if (m.revoked) {
        statusLabel = "Revoked";
        cls = "off";
      } else if (m.expires_at && m.expires_at <= now) {
        statusLabel = "Expired";
        cls = "off";
      } else if (m.max_scans && m.scan_count >= m.max_scans) {
        statusLabel = "Burned";
        cls = "burn";
      }
      status.className = `msg-status ${cls}`;
      status.textContent = statusLabel;

      metaEl.appendChild(scanTxt);
      metaEl.appendChild(status);
      if (m.has_pin) {
        const pinTag = document.createElement("span");
        pinTag.textContent = "PIN";
        metaEl.appendChild(pinTag);
      }

      btn.appendChild(top);
      btn.appendChild(metaEl);
      btn.addEventListener("click", () => loadMessageIntoEditor(m));
      msgList.appendChild(btn);
    }
  }

  searchInput.addEventListener("input", renderSidebarList);
  newMsgBtn.addEventListener("click", startNewDraft);

  async function saveCurrentMessage() {
    if (saveBtn.disabled) return;
    const isCreating = !currentId;
    saveBtn.disabled = true;
    if (saveBtnLabel) saveBtnLabel.textContent = "Saving…";
    setSavePill("Saving…", "busy");

    const doc = gatherDocument();
    let maxScans = null;
    if (qrMaxScansPreset.value === "custom") maxScans = Number(qrMaxScansCustom.value) || null;
    else if (qrMaxScansPreset.value) maxScans = Number(qrMaxScansPreset.value);

    let expiresAt = null;
    if (qrExpiryPreset.value) {
      expiresAt = Math.floor(Date.now() / 1000) + Number(qrExpiryPreset.value);
    } else if (currentId) {
      const existing = allMessages.find((x) => x.id === currentId);
      expiresAt = existing ? existing.expires_at : null;
    }

    const payload = {
      doc,
      palette: qrPalette.value,
      public_url: qrPublicUrl.value.trim() || defaultPublicUrl,
      max_scans: maxScans,
      expires_at: expiresAt,
      pin: qrPinInput.value.trim(),
      clear_pin: clearPinCheck.checked,
      revoked: qrRevokedCheck.checked,
    };

    try {
      const res = currentId
        ? await apiFetch(`/api/admin/messages/${currentId}`, { method: "PUT", body: JSON.stringify(payload) })
        : await apiFetch("/api/admin/messages", { method: "POST", body: JSON.stringify(payload) });
      await loadMessagesList();
      loadMessageIntoEditor(res.message);
      showToast(isCreating ? "Signed QR minted!" : "Changes saved & QR updated", "success");
    } catch (err) {
      showToast("Save failed: " + err.message, "error");
      setSavePill("Save failed", "dirty");
    } finally {
      saveBtn.disabled = false;
      if (saveBtnLabel) saveBtnLabel.textContent = "Save & generate QR";
    }
  }

  saveBtn.addEventListener("click", saveCurrentMessage);

  deleteMsgBtn.addEventListener("click", async () => {
    if (!currentId || !confirm("Delete this secret message and its QR permanently?")) return;
    try {
      await apiFetch(`/api/admin/messages/${currentId}`, { method: "DELETE" });
      await loadMessagesList();
      startNewDraft();
      showToast("Message deleted", "info");
    } catch (err) {
      showToast("Delete failed: " + err.message, "error");
    }
  });

  dlPngBtn.addEventListener("click", () => {
    if (currentId) window.location.href = `/api/admin/messages/${currentId}/qr.png?download=1`;
  });
  dlSvgBtn.addEventListener("click", () => {
    if (currentId) window.location.href = `/api/admin/messages/${currentId}/qr.svg?download=1`;
  });
  copyPngBtn.addEventListener("click", async () => {
    if (!currentId) return;
    try {
      const resp = await fetch(`/api/admin/messages/${currentId}/qr.png`);
      const blob = await resp.blob();
      await navigator.clipboard.write([new ClipboardItem({ "image/png": blob })]);
      showToast("QR image copied to clipboard", "success");
    } catch {
      showToast("Clipboard image copy isn't supported here — download PNG instead.", "error");
    }
  });

  function closePreviewModal() {
    previewModal.style.display = "none";
    if (logsModal.style.display === "none") document.body.classList.remove("modal-open");
  }

  previewBtn.addEventListener("click", () => {
    const doc = gatherDocument();
    window.QRDocRenderer.renderRichDocument(previewStage, doc, { playEffect: true });
    previewModal.style.display = "flex";
    document.body.classList.add("modal-open");
  });
  closePreviewBtn.addEventListener("click", closePreviewModal);
  previewModal.addEventListener("click", (e) => {
    if (e.target === previewModal) closePreviewModal();
  });

  // -------------------------------------------------------------------------
  // Activity & Cloudflare IP Logs Modal
  // -------------------------------------------------------------------------
  function formatRelativeOrLocal(tsSec) {
    if (!tsSec) return "—";
    const diff = Math.max(0, Math.floor(Date.now() / 1000) - Number(tsSec));
    if (diff < 60) return `${diff}s ago`;
    if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
    if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
    return new Date(Number(tsSec) * 1000).toLocaleString([], { dateStyle: "short", timeStyle: "short" });
  }

  function compactUa(ua) {
    if (!ua) return "—";
    if (/iPhone|iPad|iOS/i.test(ua)) return /Safari/i.test(ua) ? "iOS Safari" : "iOS App";
    if (/Android/i.test(ua)) return /Chrome/i.test(ua) ? "Android Chrome" : "Android";
    if (/Edg\//i.test(ua)) return "Edge Desktop";
    if (/Firefox\//i.test(ua)) return "Firefox";
    if (/Chrome\//i.test(ua)) return "Chrome";
    if (/Safari\//i.test(ua)) return "Safari";
    if (/curl|python|aiohttp|Go-http|bot|spider|crawl/i.test(ua)) return "Bot / Script";
    return ua.slice(0, 28) + (ua.length > 28 ? "…" : "");
  }

  function buildLogsQueryString(includeSearch = true) {
    const p = new URLSearchParams();
    p.set("limit", "150");
    if (logsMsgFilter.value) p.set("message_id", logsMsgFilter.value);
    if (logsDaysFilter.value) p.set("days", logsDaysFilter.value);
    if (logsEventFilter.value) p.set("event_type", logsEventFilter.value);
    if (logsFilterIp) p.set("ip", logsFilterIp);
    if (includeSearch && logsSearchInput.value.trim()) p.set("q", logsSearchInput.value.trim());
    return p.toString();
  }

  function populateLogsMessageSelect() {
    const prev = logsMsgFilter.value;
    logsMsgFilter.innerHTML = "";
    logsMsgFilter.appendChild(new Option("All QR messages", ""));
    for (const m of allMessages) {
      logsMsgFilter.appendChild(new Option(m.title || m.signed_key || m.id, m.id));
    }
    if (prev && Array.from(logsMsgFilter.options).some((o) => o.value === prev)) {
      logsMsgFilter.value = prev;
    }
  }

  function setLogsTab(tab) {
    logsActiveTab = tab;
    const isVisitors = tab === "visitors";
    logsTabVisitors.classList.toggle("active", isVisitors);
    logsTabEvents.classList.toggle("active", !isVisitors);
    logsTabVisitors.setAttribute("aria-selected", String(isVisitors));
    logsTabEvents.setAttribute("aria-selected", String(!isVisitors));
    logsVisitorsWrap.style.display = isVisitors ? "block" : "none";
    logsEventsWrap.style.display = isVisitors ? "none" : "block";
  }

  function syncIpChip() {
    if (logsFilterIp) {
      logsIpChipVal.textContent = logsFilterIp;
      logsIpChip.style.display = "inline-flex";
    } else {
      logsIpChip.style.display = "none";
      logsIpChipVal.textContent = "";
    }
  }

  function renderLogsSummary(summary) {
    logsSummaryGrid.innerHTML = "";
    const cards = [
      { label: "Unique IPs", val: summary.unique_ips ?? 0, sub: `${summary.page_visits ?? 0} scanner visits` },
      { label: "Total Accesses", val: summary.total_events ?? 0, sub: `Last: ${formatRelativeOrLocal(summary.last_event_at)}` },
      { label: "Successful Scans", val: summary.scans_ok ?? 0, sub: "Unlocked QR views" },
      { label: "Failed / Blocked", val: (summary.scans_failed ?? 0) + (summary.admin_login_failed ?? 0), sub: `${summary.admin_login_failed ?? 0} failed logins` },
    ];
    for (const c of cards) {
      const card = document.createElement("div");
      card.className = "logs-kpi-card";
      const lbl = document.createElement("span");
      lbl.className = "logs-kpi-label";
      lbl.textContent = c.label;
      const num = document.createElement("strong");
      num.className = "logs-kpi-val";
      num.textContent = String(c.val);
      const sub = document.createElement("small");
      sub.className = "logs-kpi-sub";
      sub.textContent = c.sub;
      card.appendChild(lbl);
      card.appendChild(num);
      card.appendChild(sub);
      logsSummaryGrid.appendChild(card);
    }
  }

  function appendSourceBadge(parent, source) {
    const b = document.createElement("span");
    const src = source || "peer";
    b.className = `src-badge src-${src}`;
    b.textContent = src.toUpperCase();
    parent.appendChild(b);
  }

  function appendOutcomePill(parent, eventType, outcome, status) {
    const pill = document.createElement("span");
    let cls = "neutral";
    if (outcome === "ok" || outcome.endsWith("_ok")) cls = "ok";
    else if (outcome === "pin_required") cls = "info";
    else if (status >= 400 || ["wrong_pin", "invalid_password", "rate_limited", "pin_locked", "csrf_blocked", "unauthorized", "revoked", "expired", "exhausted", "invalid_signature", "wrong_domain"].includes(outcome)) {
      cls = status === 401 || status === 403 || status === 429 ? "err" : "warn";
    }
    pill.className = `outcome-pill ${cls}`;
    pill.textContent = outcome ? `${eventType}: ${outcome}` : eventType;
    parent.appendChild(pill);
  }

  function renderLogsVisitors(visitors) {
    logsVisitorsBody.innerHTML = "";
    if (!visitors || visitors.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 8;
      td.className = "logs-empty-cell";
      td.textContent = "No visitor IP records match these filters yet.";
      tr.appendChild(td);
      logsVisitorsBody.appendChild(tr);
      return;
    }
    for (const v of visitors) {
      const tr = document.createElement("tr");

      const tdIp = document.createElement("td");
      const ipBtn = document.createElement("button");
      ipBtn.type = "button";
      ipBtn.className = "ip-btn";
      ipBtn.title = "Click to inspect all events from this IP";
      ipBtn.textContent = v.ip;
      ipBtn.addEventListener("click", () => {
        logsFilterIp = v.ip;
        syncIpChip();
        setLogsTab("events");
        loadLogsModal();
      });
      tdIp.appendChild(ipBtn);
      tdIp.appendChild(document.createTextNode(" "));
      appendSourceBadge(tdIp, v.ip_source);

      const tdCountry = document.createElement("td");
      tdCountry.textContent = v.country || "—";

      const tdHits = document.createElement("td");
      const hitsStrong = document.createElement("strong");
      hitsStrong.textContent = String(v.total_hits ?? 0);
      tdHits.appendChild(hitsStrong);

      const tdScans = document.createElement("td");
      tdScans.textContent = `${v.scans_ok ?? 0} / ${v.scans_failed ?? 0}`;

      const tdVisits = document.createElement("td");
      tdVisits.textContent = String(v.page_visits ?? 0);

      const tdMsgs = document.createElement("td");
      tdMsgs.textContent = String(v.unique_messages ?? 0);

      const tdSeen = document.createElement("td");
      tdSeen.textContent = `${formatRelativeOrLocal(v.first_seen)} → ${formatRelativeOrLocal(v.last_seen)}`;

      const tdUa = document.createElement("td");
      tdUa.className = "ua-cell";
      tdUa.textContent = compactUa(v.last_user_agent);
      if (v.last_user_agent) tdUa.title = v.last_user_agent;

      tr.append(tdIp, tdCountry, tdHits, tdScans, tdVisits, tdMsgs, tdSeen, tdUa);
      logsVisitorsBody.appendChild(tr);
    }
  }

  function renderLogsEvents(events) {
    logsEventsBody.innerHTML = "";
    if (!events || events.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 7;
      td.className = "logs-empty-cell";
      td.textContent = "No recent events match these filters.";
      tr.appendChild(td);
      logsEventsBody.appendChild(tr);
      return;
    }
    for (const ev of events) {
      const tr = document.createElement("tr");

      const tdTime = document.createElement("td");
      tdTime.textContent = formatRelativeOrLocal(ev.ts);
      tdTime.title = new Date(Number(ev.ts) * 1000).toLocaleString();

      const tdIp = document.createElement("td");
      const ipBtn = document.createElement("button");
      ipBtn.type = "button";
      ipBtn.className = "ip-btn";
      ipBtn.textContent = ev.ip;
      ipBtn.addEventListener("click", () => {
        logsFilterIp = ev.ip;
        syncIpChip();
        loadLogsModal();
      });
      tdIp.appendChild(ipBtn);
      tdIp.appendChild(document.createTextNode(" "));
      appendSourceBadge(tdIp, ev.ip_source);
      if (ev.country) {
        const ctry = document.createElement("span");
        ctry.className = "logs-country-tag";
        ctry.textContent = ev.country;
        tdIp.appendChild(document.createTextNode(" "));
        tdIp.appendChild(ctry);
      }

      const tdEv = document.createElement("td");
      appendOutcomePill(tdEv, ev.event_type, ev.outcome, ev.status);

      const tdTarget = document.createElement("td");
      tdTarget.textContent = ev.message_title || ev.message_id || ev.path;
      if (ev.message_id && ev.message_title) tdTarget.title = `${ev.message_title} (${ev.message_id})`;

      const tdStatus = document.createElement("td");
      tdStatus.textContent = `${ev.status} · ${ev.duration_ms}ms`;

      const tdRay = document.createElement("td");
      tdRay.className = "mono-cell";
      tdRay.textContent = ev.cf_ray || "—";

      const tdUa = document.createElement("td");
      tdUa.className = "ua-cell";
      tdUa.textContent = compactUa(ev.user_agent);
      if (ev.user_agent) tdUa.title = ev.user_agent;

      tr.append(tdTime, tdIp, tdEv, tdTarget, tdStatus, tdRay, tdUa);
      logsEventsBody.appendChild(tr);
    }
  }

  async function loadLogsModal() {
    try {
      const data = await apiFetch(`/api/admin/logs?${buildLogsQueryString(true)}`);
      const pc = data.proxy_config || {};
      if (pc.trust_proxy && pc.trust_cloudflare) {
        logsProxyBadge.textContent = "Cloudflare IP active";
        logsProxyBadge.className = "pill saved";
      } else if (pc.trust_proxy) {
        logsProxyBadge.textContent = "Proxy XFF active";
        logsProxyBadge.className = "pill busy";
      } else {
        logsProxyBadge.textContent = "Direct peer IP";
        logsProxyBadge.className = "pill";
      }
      renderLogsSummary(data.summary || {});
      renderLogsVisitors(data.visitors || []);
      renderLogsEvents(data.events || []);
    } catch (err) {
      showToast("Could not load access logs: " + err.message, "error");
    }
  }

  function openLogsModal(presetMessageId = "") {
    populateLogsMessageSelect();
    if (presetMessageId) logsMsgFilter.value = presetMessageId;
    logsFilterIp = "";
    syncIpChip();
    logsModal.style.display = "flex";
    document.body.classList.add("modal-open");
    loadLogsModal();
  }

  function closeLogsModal() {
    logsModal.style.display = "none";
    if (previewModal.style.display === "none") document.body.classList.remove("modal-open");
  }

  logsBtn.addEventListener("click", () => openLogsModal(""));
  msgLogsBtn.addEventListener("click", () => {
    if (currentId) openLogsModal(currentId);
  });
  closeLogsBtn.addEventListener("click", closeLogsModal);
  logsModal.addEventListener("click", (e) => {
    if (e.target === logsModal) closeLogsModal();
  });
  logsRefreshBtn.addEventListener("click", loadLogsModal);
  logsMsgFilter.addEventListener("change", loadLogsModal);
  logsDaysFilter.addEventListener("change", loadLogsModal);
  logsEventFilter.addEventListener("change", loadLogsModal);
  logsSearchInput.addEventListener("input", () => {
    clearTimeout(logsSearchTimer);
    logsSearchTimer = setTimeout(loadLogsModal, 220);
  });
  logsClearIpBtn.addEventListener("click", () => {
    logsFilterIp = "";
    syncIpChip();
    loadLogsModal();
  });
  logsTabVisitors.addEventListener("click", () => setLogsTab("visitors"));
  logsTabEvents.addEventListener("click", () => setLogsTab("events"));
  logsExportBtn.addEventListener("click", () => {
    window.location.href = `/api/admin/logs/export?${buildLogsQueryString(false)}`;
  });
  logsClearBtn.addEventListener("click", async () => {
    if (!confirm("Clear all recorded access & IP logs? This cannot be undone.")) return;
    try {
      const res = await apiFetch("/api/admin/logs", { method: "DELETE", body: JSON.stringify({}) });
      showToast(`Cleared ${res.deleted ?? 0} log entries`, "info");
      loadLogsModal();
    } catch (err) {
      showToast("Failed to clear logs: " + err.message, "error");
    }
  });

  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "s") {
      if (studioView.style.display !== "none") {
        e.preventDefault();
        saveCurrentMessage();
      }
    } else if (e.key === "Escape") {
      const lb = document.getElementById("lightbox");
      if (lb && lb.style.display !== "none") {
        lb.style.display = "none";
      } else if (logsModal.style.display !== "none") {
        closeLogsModal();
      } else if (previewModal.style.display !== "none") {
        closePreviewModal();
      }
    }
  });

  // Bootstrap session check
  (async function init() {
    try {
      const s = await apiFetch("/api/admin/session");
      if (s.authenticated) showStudio(s);
      else showLogin();
    } catch {
      showLogin();
    }
  })();
})();
