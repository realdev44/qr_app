/* Public Dual-Layer QR Scanner wired to POST /api/scan */

(function () {
  const video = document.getElementById("video");
  const viewCanvas = document.getElementById("viewCanvas");
  const viewCtx = viewCanvas.getContext("2d", { willReadFrequently: true });
  const canvasWrap = document.getElementById("canvasWrap");
  const guideOverlay = document.getElementById("guideOverlay");
  const guideFrame = document.getElementById("guideFrame");
  const placeholder = document.getElementById("placeholder");
  const dropZone = document.getElementById("dropZone");
  const verifyOverlay = document.getElementById("verifyOverlay");

  const startCamBtn = document.getElementById("startCamBtn");
  const stopCamBtn = document.getElementById("stopCamBtn");
  const torchBtn = document.getElementById("torchBtn");
  const fileInput = document.getElementById("fileInput");
  const photoInput = document.getElementById("photoInput");
  const pasteBtn = document.getElementById("pasteBtn");
  const scanAnotherBtn = document.getElementById("scanAnotherBtn");

  const statusText = document.getElementById("statusText");
  const gridInfo = document.getElementById("gridInfo");
  const scanBanner = document.getElementById("scanBanner");

  const scannerSection = document.getElementById("scannerSection");
  const pinSection = document.getElementById("pinSection");
  const pinTitle = document.getElementById("pinTitle");
  const pinForm = document.getElementById("pinForm");
  const pinInput = document.getElementById("pinInput");
  const pinError = document.getElementById("pinError");
  const pinCancelBtn = document.getElementById("pinCancelBtn");

  const viewerSection = document.getElementById("viewerSection");
  const viewerMeta = document.getElementById("viewerMeta");
  const docStage = document.getElementById("docStage");

  // Offscreen canvases (allocated once for 60 FPS live video)
  const scanCanvas = document.createElement("canvas");
  scanCanvas.width = 480;
  scanCanvas.height = 480;
  const scanCtx = scanCanvas.getContext("2d", { willReadFrequently: true });

  const hiResCanvas = document.createElement("canvas");
  hiResCanvas.width = 720;
  hiResCanvas.height = 720;
  const hiResCtx = hiResCanvas.getContext("2d", { willReadFrequently: true });

  const extractCanvas = document.createElement("canvas");
  const extractCtx = extractCanvas.getContext("2d", { willReadFrequently: true });

  let stream = null;
  let scanTimerId = null;
  let scanTickCount = 0;
  let torchOn = false;
  let pendingScanPayload = null;
  let submitting = false;

  // -------------------------------------------------------------------------
  // Homography, Matrix Size Auto-Calibration & Dual-Layer Chroma Extraction
  // -------------------------------------------------------------------------
  function buildHomography(loc, N) {
    const x0 = loc.topLeftCorner.x, y0 = loc.topLeftCorner.y;
    const x1 = loc.topRightCorner.x, y1 = loc.topRightCorner.y;
    const x2 = loc.bottomRightCorner.x, y2 = loc.bottomRightCorner.y;
    const x3 = loc.bottomLeftCorner.x, y3 = loc.bottomLeftCorner.y;

    const dx1 = x1 - x2, dx2 = x3 - x2, sx = x0 - x1 + x2 - x3;
    const dy1 = y1 - y2, dy2 = y3 - y2, sy = y0 - y1 + y2 - y3;

    let a, b, c, d, e, f, g, h;
    if (Math.abs(sx) < 1e-6 && Math.abs(sy) < 1e-6) {
      a = x1 - x0; b = x3 - x0; c = x0;
      d = y1 - y0; e = y3 - y0; f = y0;
      g = 0; h = 0;
    } else {
      const denom = dx1 * dy2 - dy1 * dx2;
      if (Math.abs(denom) < 1e-9) {
        a = x1 - x0; b = x3 - x0; c = x0;
        d = y1 - y0; e = y3 - y0; f = y0;
        g = 0; h = 0;
      } else {
        g = (sx * dy2 - sy * dx2) / denom;
        h = (dx1 * sy - dy1 * sx) / denom;
        a = x1 - x0 + g * x1;
        b = x3 - x0 + h * x3;
        c = x0;
        d = y1 - y0 + g * y1;
        e = y3 - y0 + h * y3;
        f = y0;
      }
    }

    return (u, v) => {
      const s = u / N;
      const t = v / N;
      const w = g * s + h * t + 1;
      return { x: (a * s + b * t + c) / w, y: (d * s + e * t + f) / w };
    };
  }

  function estimateMatrixSize(loc) {
    const topC = Math.hypot(loc.topRightCorner.x - loc.topLeftCorner.x, loc.topRightCorner.y - loc.topLeftCorner.y);
    const topF = Math.hypot(loc.topRightFinderPattern.x - loc.topLeftFinderPattern.x, loc.topRightFinderPattern.y - loc.topLeftFinderPattern.y);
    const leftC = Math.hypot(loc.bottomLeftCorner.x - loc.topLeftCorner.x, loc.bottomLeftCorner.y - loc.topLeftCorner.y);
    const leftF = Math.hypot(loc.bottomLeftFinderPattern.x - loc.topLeftFinderPattern.x, loc.bottomLeftFinderPattern.y - loc.topLeftFinderPattern.y);
    const ests = [];
    if (topC - topF > 1) ests.push((7 * topC) / (topC - topF));
    if (leftC - leftF > 1) ests.push((7 * leftC) / (leftC - leftF));
    const rawN = ests.length ? ests.reduce((a, b) => a + b, 0) / ests.length : 29;
    const version = Math.max(1, Math.min(14, Math.round((rawN - 17) / 4)));
    return 17 + 4 * version;
  }

  function scoreMatrixSizeCandidate(imgData, loc, N) {
    const { data, width, height } = imgData;
    const project = buildHomography(loc, N);
    const getLum = (u, v) => {
      const pt = project(u, v);
      const ix = Math.round(pt.x), iy = Math.round(pt.y);
      if (ix < 0 || ix >= width || iy < 0 || iy >= height) return null;
      const idx = (iy * width + ix) * 4;
      return 0.299 * data[idx] + 0.587 * data[idx + 1] + 0.114 * data[idx + 2];
    };
    let darkSum = 0, darkCnt = 0, lightSum = 0, lightCnt = 0;
    for (let r = 0; r < 8; r++) {
      for (let c = 0; c < 8; c++) {
        const val = getLum(c + 0.5, r + 0.5);
        if (val === null) continue;
        const sep = r === 7 || c === 7;
        const wr = !sep && ((r === 1 || r === 5) && c >= 1 && c <= 5 || (c === 1 || c === 5) && r >= 1 && r <= 5);
        if (sep || wr) { lightSum += val; lightCnt++; } else { darkSum += val; darkCnt++; }
      }
    }
    if (!darkCnt || !lightCnt) return -1e9;
    return lightSum / lightCnt - darkSum / darkCnt;
  }

  function autoCalibrateMatrixSize(imgData, loc) {
    const estN = estimateMatrixSize(loc);
    const estV = Math.round((estN - 17) / 4);
    const vers = new Set();
    for (let dv = -2; dv <= 2; dv++) vers.add(Math.max(1, Math.min(14, estV + dv)));
    const scored = Array.from(vers).map((v) => {
      const N = 17 + 4 * v;
      return { N, score: scoreMatrixSizeCandidate(imgData, loc, N) };
    });
    scored.sort((a, b) => b.score - a.score);
    return scored.map((x) => x.N);
  }

  function sampleRGB(imgData, cx, cy) {
    const { data, width, height } = imgData;
    const ix = Math.round(cx), iy = Math.round(cy);
    let r = 0, g = 0, b = 0, count = 0;
    for (let dy = -1; dy <= 1; dy++) {
      for (let dx = -1; dx <= 1; dx++) {
        const px = ix + dx, py = iy + dy;
        if (px >= 0 && px < width && py >= 0 && py < height) {
          const idx = (py * width + px) * 4;
          r += data[idx]; g += data[idx + 1]; b += data[idx + 2]; count++;
        }
      }
    }
    return count > 0 ? [r / count, g / count, b / count] : [255, 255, 255];
  }

  const luminance = ([r, g, b]) => 0.299 * r + 0.587 * g + 0.114 * b;
  const rgbDist = (a, b) => Math.hypot(a[0] - b[0], a[1] - b[1], a[2] - b[2]);
  const dot3 = (a, b) => a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
  const sub3 = (a, b) => [a[0] - b[0], a[1] - b[1], a[2] - b[2]];
  const mid3 = (a, b) => [(a[0] + b[0]) * 0.5, (a[1] + b[1]) * 0.5, (a[2] + b[2]) * 0.5];
  const zeroSum = ([r, g, b]) => {
    const m = (r + g + b) / 3;
    return [r - m, g - m, b - m];
  };

  function autoStretchImageData(imgData) {
    const { data, width, height } = imgData;
    const hist = new Uint32Array(256);
    const total = width * height;
    for (let i = 0; i < data.length; i += 4) {
      const y = Math.min(255, Math.max(0, Math.round(0.299 * data[i] + 0.587 * data[i + 1] + 0.114 * data[i + 2])));
      hist[y]++;
    }
    let p2 = 0, p98 = 255, cum = 0;
    for (let v = 0; v < 256; v++) {
      cum += hist[v];
      if (cum >= total * 0.02) { p2 = v; break; }
    }
    cum = 0;
    for (let v = 255; v >= 0; v--) {
      cum += hist[v];
      if (cum >= total * 0.02) { p98 = v; break; }
    }
    if (p98 - p2 <= 5) return null;
    const out = new Uint8ClampedArray(data.length);
    const scale = 255 / (p98 - p2);
    for (let i = 0; i < data.length; i += 4) {
      const y = 0.299 * data[i] + 0.587 * data[i + 1] + 0.114 * data[i + 2];
      const s = Math.min(255, Math.max(0, Math.round((y - p2) * scale)));
      out[i] = s; out[i + 1] = s; out[i + 2] = s; out[i + 3] = 255;
    }
    return new ImageData(out, width, height);
  }

  const ALIGN_CENTERS = {
    1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34],
    7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46], 10: [6, 28, 50],
    11: [6, 30, 54], 12: [6, 32, 58], 13: [6, 34, 62], 14: [6, 26, 46, 66],
  };

  function stampCanonicalQRStructure(mat, N) {
    for (const [r0, c0] of [[0, 0], [0, N - 7], [N - 7, 0]]) {
      for (let dr = 0; dr < 7; dr++) {
        for (let dc = 0; dc < 7; dc++) {
          mat[r0 + dr][c0 + dc] = dr === 0 || dr === 6 || dc === 0 || dc === 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4);
        }
      }
    }
    for (let i = 0; i < 8; i++) {
      mat[7][i] = false; mat[i][7] = false;
      mat[7][N - 8 + i] = false; mat[i][N - 8] = false;
      mat[N - 8][i] = false; mat[N - 8 + i][7] = false;
    }
    for (let i = 8; i < N - 8; i++) {
      mat[6][i] = i % 2 === 0;
      mat[i][6] = i % 2 === 0;
    }
    if (N >= 21) mat[N - 8][8] = true;
    const ver = Math.round((N - 17) / 4);
    for (const ar of (ALIGN_CENTERS[ver] || [])) {
      for (const ac of (ALIGN_CENTERS[ver] || [])) {
        if ((ar < 9 && ac < 9) || (ar < 9 && ac > N - 9) || (ar > N - 9 && ac < 9)) continue;
        for (let dr = -2; dr <= 2; dr++) {
          for (let dc = -2; dc <= 2; dc++) {
            mat[ar + dr][ac + dc] = Math.max(Math.abs(dr), Math.abs(dc)) !== 1;
          }
        }
      }
    }
  }

  function renderAndDecodeBits(bitsMatrix, N, rotate180) {
    const unrot = Array.from({ length: N }, (_, r) =>
      Array.from({ length: N }, (_, c) => Boolean(rotate180 ? bitsMatrix[N - 1 - r][N - 1 - c] : bitsMatrix[r][c]))
    );
    stampCanonicalQRStructure(unrot, N);

    const scale = 8;
    const border = 4;
    const outSize = (N + border * 2) * scale;
    extractCanvas.width = outSize;
    extractCanvas.height = outSize;
    extractCtx.fillStyle = "#FFFFFF";
    extractCtx.fillRect(0, 0, outSize, outSize);
    extractCtx.fillStyle = "#000000";

    for (let r = 0; r < N; r++) {
      for (let c = 0; c < N; c++) {
        if (unrot[r][c]) extractCtx.fillRect((c + border) * scale, (r + border) * scale, scale, scale);
      }
    }
    const exData = extractCtx.getImageData(0, 0, outSize, outSize);
    return jsQR(exData.data, outSize, outSize, { inversionAttempts: "dontInvert" });
  }

  function computeLocalMeanLum(lumMat, N, radius = 3) {
    return Array.from({ length: N }, (_, r) =>
      Array.from({ length: N }, (_, c) => {
        let sum = 0, cnt = 0;
        for (let rr = Math.max(0, r - radius); rr <= Math.min(N - 1, r + radius); rr++) {
          for (let cc = Math.max(0, c - radius); cc <= Math.min(N - 1, c + radius); cc++) {
            sum += lumMat[rr][cc]; cnt++;
          }
        }
        return sum / cnt;
      })
    );
  }

  function kmeans2RGB(pts) {
    if (pts.length < 2) return [[0, 0, 0], [255, 255, 255]];
    let minV = [255, 255, 255], maxV = [0, 0, 0];
    for (const p of pts) {
      for (let k = 0; k < 3; k++) {
        if (p[k] < minV[k]) minV[k] = p[k];
        if (p[k] > maxV[k]) maxV[k] = p[k];
      }
    }
    const spans = [maxV[0] - minV[0], maxV[1] - minV[1], maxV[2] - minV[2]];
    const ch = spans.indexOf(Math.max(...spans));
    let c0 = pts[0].slice(), c1 = pts[0].slice();
    let bestMin = Infinity, bestMax = -Infinity;
    for (const p of pts) {
      if (p[ch] < bestMin) { bestMin = p[ch]; c0 = p.slice(); }
      if (p[ch] > bestMax) { bestMax = p[ch]; c1 = p.slice(); }
    }
    for (let it = 0; it < 12; it++) {
      const s0 = [0, 0, 0], s1 = [0, 0, 0];
      let n0 = 0, n1 = 0;
      for (const p of pts) {
        const d0 = (p[0] - c0[0]) ** 2 + (p[1] - c0[1]) ** 2 + (p[2] - c0[2]) ** 2;
        const d1 = (p[0] - c1[0]) ** 2 + (p[1] - c1[1]) ** 2 + (p[2] - c1[2]) ** 2;
        if (d1 < d0) { s1[0] += p[0]; s1[1] += p[1]; s1[2] += p[2]; n1++; }
        else { s0[0] += p[0]; s0[1] += p[1]; s0[2] += p[2]; n0++; }
      }
      if (n0 > 0) c0 = [s0[0] / n0, s0[1] / n0, s0[2] / n0];
      if (n1 > 0) c1 = [s1[0] / n1, s1[1] / n1, s1[2] / n1];
    }
    return [c0, c1];
  }

  function orientByHiddenFinder(samples, isLightMat, N, c0, c1, groupIsLight, rotate180) {
    let score = 0;
    const checkCoord = (rr, cc, expectDark) => {
      const r = rotate180 ? N - 1 - rr : rr;
      const c = rotate180 ? N - 1 - cc : cc;
      if (isLightMat[r][c] !== groupIsLight) return;
      const p = samples[r][c];
      const d0 = (p[0] - c0[0]) ** 2 + (p[1] - c0[1]) ** 2 + (p[2] - c0[2]) ** 2;
      const d1 = (p[0] - c1[0]) ** 2 + (p[1] - c1[1]) ** 2 + (p[2] - c1[2]) ** 2;
      score += expectDark ? (d0 - d1) : (d1 - d0);
    };
    for (let rr = 2; rr <= 4; rr++) for (let cc = 2; cc <= 4; cc++) checkCoord(rr, cc, true);
    for (let cc = 1; cc <= 5; cc++) { checkCoord(1, cc, false); checkCoord(5, cc, false); }
    return score < 0 ? [c1, c0] : [c0, c1];
  }

  function autoDetectSwatches(imgData, project, N) {
    const validDs = [];
    for (let i = 0; i <= 17; i++) {
      const d = 2.0 + 0.25 * i;
      const p00 = project(-d, -d), p01 = project(N + d, -d);
      const p10 = project(-d, N + d), p11 = project(N + d, N + d);
      const s00 = sampleRGB(imgData, p00.x, p00.y);
      const s01 = sampleRGB(imgData, p01.x, p01.y);
      const s10 = sampleRGB(imgData, p10.x, p10.y);
      const s11 = sampleRGB(imgData, p11.x, p11.y);
      const l00 = luminance(s00), l01 = luminance(s01), l10 = luminance(s10), l11 = luminance(s11);
      if (l10 >= 175 || l11 >= 175) continue;
      if (l00 <= l10 + 25 || l01 <= l11 + 25) continue;
      const okLight = rgbDist(s01, s00) > 18 || rgbDist(zeroSum(s01), zeroSum(s00)) > 10;
      const okDark = rgbDist(s11, s10) > 18 || rgbDist(zeroSum(s11), zeroSum(s10)) > 10;
      if (okLight && okDark) validDs.push(d);
    }
    if (!validDs.length) return null;
    let bestRun = [], curRun = [validDs[0]];
    for (let i = 1; i < validDs.length; i++) {
      if (Math.abs(validDs[i] - curRun[curRun.length - 1] - 0.25) < 1e-6) curRun.push(validDs[i]);
      else { if (curRun.length > bestRun.length) bestRun = curRun; curRun = [validDs[i]]; }
    }
    if (curRun.length > bestRun.length) bestRun = curRun;
    const dCenter = bestRun.reduce((a, b) => a + b, 0) / bestRun.length;
    const sampleCorner = (mu, mv) => {
      const pt = project(mu, mv);
      return sampleRGB(imgData, pt.x, pt.y);
    };
    return {
      sw00: sampleCorner(-dCenter, -dCenter),
      sw01: sampleCorner(N + dCenter, -dCenter),
      sw10: sampleCorner(-dCenter, N + dCenter),
      sw11: sampleCorner(N + dCenter, N + dCenter),
    };
  }

  function decodeHiddenForN(imgData, loc, N) {
    const project = buildHomography(loc, N);
    const samples = Array.from({ length: N }, (_, r) =>
      Array.from({ length: N }, (_, c) => {
        const pt = project(c + 0.5, r + 0.5);
        return sampleRGB(imgData, pt.x, pt.y);
      })
    );
    const zsSamples = samples.map((row) => row.map(zeroSum));
    const lumMat = samples.map((row) => row.map(luminance));
    const localLum = computeLocalMeanLum(lumMat, N, 3);
    const isLightLocal = lumMat.map((row, r) => row.map((v, c) => v >= localLum[r][c]));

    const tryVectors = (feat, c00, c01, c10, c11, isL, rot180) => {
      const vLight = sub3(c01, c00), mLight = mid3(c00, c01);
      const vDark = sub3(c11, c10), mDark = mid3(c10, c11);
      const bits = Array.from({ length: N }, (_, r) =>
        Array.from({ length: N }, (_, c) => {
          const vec = feat[r][c];
          return isL[r][c] ? dot3(sub3(vec, mLight), vLight) > 0 : dot3(sub3(vec, mDark), vDark) > 0;
        })
      );
      return renderAndDecodeBits(bits, N, rot180);
    };

    const detected = autoDetectSwatches(imgData, project, N);
    if (detected) {
      const { sw00, sw01, sw10, sw11 } = detected;
      const lumThresh = 0.25 * (luminance(sw00) + luminance(sw01) + luminance(sw10) + luminance(sw11));
      const isLightGlobal = lumMat.map((row) => row.map((v) => v >= lumThresh));
      const z00 = zeroSum(sw00), z01 = zeroSum(sw01), z10 = zeroSum(sw10), z11 = zeroSum(sw11);
      for (const [feat, c00, c01, c10, c11, isL] of [
        [samples, sw00, sw01, sw10, sw11, isLightGlobal],
        [zsSamples, z00, z01, z10, z11, isLightGlobal],
        [samples, sw00, sw01, sw10, sw11, isLightLocal],
        [zsSamples, z00, z01, z10, z11, isLightLocal],
      ]) {
        const dec = tryVectors(feat, c00, c01, c10, c11, isL, true);
        if (dec) return { decoded: dec, N };
      }
    }

    for (const feat of [samples, zsSamples]) {
      const lightPts = [], darkPts = [];
      for (let r = 0; r < N; r++) {
        for (let c = 0; c < N; c++) (isLightLocal[r][c] ? lightPts : darkPts).push(feat[r][c]);
      }
      const [lc0, lc1] = kmeans2RGB(lightPts);
      const [dc0, dc1] = kmeans2RGB(darkPts);
      for (const rot180 of [true, false]) {
        const [k00, k01] = orientByHiddenFinder(feat, isLightLocal, N, lc0, lc1, true, rot180);
        const [k10, k11] = orientByHiddenFinder(feat, isLightLocal, N, dc0, dc1, false, rot180);
        const dec = tryVectors(feat, k00, k01, k10, k11, isLightLocal, rot180);
        if (dec) return { decoded: dec, N };
      }
    }
    return { decoded: null, N };
  }

  function decodeDualFrame(imgData, opts = {}) {
    const { fastLive = false, allowStretch = true } = opts;
    let publicQR = jsQR(imgData.data, imgData.width, imgData.height, { inversionAttempts: "dontInvert" });
    if (!publicQR && allowStretch) {
      const stretched = autoStretchImageData(imgData);
      if (stretched) publicQR = jsQR(stretched.data, stretched.width, stretched.height, { inversionAttempts: "dontInvert" });
    }
    if (!publicQR) return { publicQR: null, hiddenResult: null };

    const exactN = publicQR.version ? 17 + 4 * publicQR.version : null;
    const candidates = fastLive && exactN
      ? [exactN]
      : (exactN ? [exactN, ...autoCalibrateMatrixSize(imgData, publicQR.location).filter((n) => n !== exactN)] : autoCalibrateMatrixSize(imgData, publicQR.location));

    let firstTry = null;
    for (const N of candidates.slice(0, 4)) {
      const res = decodeHiddenForN(imgData, publicQR.location, N);
      if (!firstTry) firstTry = res;
      if (res.decoded) return { publicQR, hiddenResult: res };
    }
    return { publicQR, hiddenResult: firstTry };
  }

  // -------------------------------------------------------------------------
  // Backend Unlock Flow (POST /api/scan)
  // -------------------------------------------------------------------------
  function showBanner(msg, isError = true) {
    scanBanner.textContent = msg;
    scanBanner.className = `banner${isError ? " error" : ""}`;
    scanBanner.style.display = "block";
  }

  function hideBanner() {
    scanBanner.style.display = "none";
  }

  async function submitScanToServer(publicUrl, hiddenKey, pin = "") {
    if (submitting) return;
    submitting = true;
    if (verifyOverlay) verifyOverlay.classList.add("show");
    statusText.textContent = "Verifying secret signature…";
    try {
      const resp = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ public_url: publicUrl, hidden_key: hiddenKey, pin }),
      });
      const data = await resp.json();

      if (data.pin_required) {
        stopCamera();
        pendingScanPayload = { publicUrl, hiddenKey };
        pinTitle.textContent = data.title ? `Unlock "${data.title}"` : "PIN Required";
        pinInput.value = "";
        pinError.style.display = "none";
        scannerSection.style.display = "none";
        pinSection.style.display = "flex";
        scanAnotherBtn.style.display = "";
        pinInput.focus();
        return;
      }

      if (!resp.ok || !data.ok) {
        if (pinSection.style.display !== "none" && data.code === "wrong_pin") {
          pinError.textContent = data.error || "Incorrect PIN.";
          pinError.style.display = "block";
          pinInput.select();
        } else {
          pinSection.style.display = "none";
          scannerSection.style.display = "flex";
          showBanner(data.error || "This QR code could not be unlocked.", true);
          statusText.textContent = "Scan rejected";
        }
        return;
      }

      // Unlocked!
      stopCamera();
      hideBanner();
      pendingScanPayload = null;
      scannerSection.style.display = "none";
      pinSection.style.display = "none";
      viewerSection.style.display = "flex";
      scanAnotherBtn.style.display = "";

      viewerMeta.innerHTML = "";
      const left = document.createElement("span");
      left.className = "meta-pill ok";
      left.textContent = "✓ Authentic Signed QR";
      viewerMeta.appendChild(left);

      if (data.meta && data.meta.remaining_scans !== null && data.meta.remaining_scans !== undefined) {
        const rem = document.createElement("span");
        rem.className = data.meta.remaining_scans === 0 ? "meta-pill warn" : "meta-pill";
        rem.textContent = data.meta.remaining_scans === 0
          ? "🔥 Last view (burned after this read)"
          : `👁 ${data.meta.remaining_scans} view${data.meta.remaining_scans === 1 ? "" : "s"} left`;
        viewerMeta.appendChild(rem);
      }

      window.QRDocRenderer.renderRichDocument(docStage, data.doc, { playEffect: true });
    } catch (err) {
      showBanner("Network error communicating with server: " + err.message, true);
    } finally {
      submitting = false;
      if (verifyOverlay) verifyOverlay.classList.remove("show");
    }
  }

  function resetToScanner() {
    viewerSection.style.display = "none";
    pinSection.style.display = "none";
    scannerSection.style.display = "flex";
    scanAnotherBtn.style.display = "none";
    pendingScanPayload = null;
    hideBanner();
    guideFrame.classList.remove("state-l1", "state-l2");
    statusText.textContent = "Ready to scan";
    gridInfo.textContent = "";
  }

  scanAnotherBtn.addEventListener("click", resetToScanner);
  pinCancelBtn.addEventListener("click", resetToScanner);
  pinForm.addEventListener("submit", (e) => {
    e.preventDefault();
    if (!pendingScanPayload) return;
    submitScanToServer(pendingScanPayload.publicUrl, pendingScanPayload.hiddenKey, pinInput.value);
  });

  function applyScanResult(res, clearFirst = false, coordScale = 1) {
    if (clearFirst) viewCtx.clearRect(0, 0, viewCanvas.width, viewCanvas.height);
    if (!res.publicQR) {
      guideFrame.classList.remove("state-l1", "state-l2");
      return false;
    }

    guideFrame.classList.add("state-l1");
    const loc = res.publicQR.location;
    viewCtx.strokeStyle = res.hiddenResult?.decoded ? "#22c55e" : "#f59e0b";
    viewCtx.lineWidth = Math.max(3, Math.round(viewCanvas.width / 160));
    viewCtx.beginPath();
    viewCtx.moveTo(loc.topLeftCorner.x * coordScale, loc.topLeftCorner.y * coordScale);
    viewCtx.lineTo(loc.topRightCorner.x * coordScale, loc.topRightCorner.y * coordScale);
    viewCtx.lineTo(loc.bottomRightCorner.x * coordScale, loc.bottomRightCorner.y * coordScale);
    viewCtx.lineTo(loc.bottomLeftCorner.x * coordScale, loc.bottomLeftCorner.y * coordScale);
    viewCtx.closePath();
    viewCtx.stroke();

    if (res.hiddenResult) gridInfo.textContent = `${res.hiddenResult.N}×${res.hiddenResult.N}`;

    if (res.hiddenResult && res.hiddenResult.decoded) {
      guideFrame.classList.remove("state-l1");
      guideFrame.classList.add("state-l2");
      if (navigator.vibrate) navigator.vibrate(60);
      submitScanToServer(res.publicQR.data, res.hiddenResult.decoded.data);
      return true;
    }
    statusText.textContent = "Layer 1 locked — hold steady…";
    return false;
  }

  // -------------------------------------------------------------------------
  // Camera Loop (60 FPS GPU Video + 160ms Offscreen Decode)
  // -------------------------------------------------------------------------
  function stopCamera() {
    if (scanTimerId) clearTimeout(scanTimerId);
    scanTimerId = null;
    if (stream) {
      stream.getTracks().forEach((t) => t.stop());
      stream = null;
    }
    video.style.display = "none";
    video.srcObject = null;
    canvasWrap.classList.remove("live");
    viewCtx.clearRect(0, 0, viewCanvas.width, viewCanvas.height);
    torchOn = false;
    torchBtn.style.display = "none";
    startCamBtn.style.display = "";
    stopCamBtn.style.display = "none";
  }

  startCamBtn.addEventListener("click", async () => {
    hideBanner();
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      showBanner("Live camera requires HTTPS (e.g. Cloudflare) or localhost. Use 'Take Photo' or 'Upload Screenshot' instead!", true);
      return;
    }
    try {
      stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: { ideal: "environment" }, width: { ideal: 1280 }, height: { ideal: 1280 } },
        audio: false,
      });
      video.srcObject = stream;
      await video.play();
      video.style.display = "block";
      canvasWrap.classList.add("live");
      viewCanvas.width = 480;
      viewCanvas.height = 480;
      viewCtx.clearRect(0, 0, 480, 480);
      guideOverlay.style.display = "flex";
      canvasWrap.classList.remove("upload-mode");
      placeholder.style.display = "none";
      startCamBtn.style.display = "none";
      stopCamBtn.style.display = "";
      statusText.textContent = "Camera active — align QR code inside box";

      const track = stream.getVideoTracks()[0];
      if (track && typeof track.getCapabilities === "function" && track.getCapabilities().torch) {
        torchBtn.style.display = "";
        torchBtn.textContent = "Flashlight: Off";
      }

      scanTickCount = 0;
      const scheduleScan = () => {
        if (!stream) return;
        if (video.readyState === video.HAVE_ENOUGH_DATA && !submitting) {
          const vw = video.videoWidth, vh = video.videoHeight;
          const side = Math.min(vw, vh);
          const sx = (vw - side) / 2, sy = (vh - side) / 2;
          scanCtx.drawImage(video, sx, sy, side, side, 0, 0, 480, 480);
          const imgData = scanCtx.getImageData(0, 0, 480, 480);
          let res = decodeDualFrame(imgData, { fastLive: true, allowStretch: scanTickCount % 3 === 0 });
          let coordScale = 1;
          if (res.publicQR && !res.hiddenResult?.decoded && side >= 640) {
            hiResCtx.drawImage(video, sx, sy, side, side, 0, 0, 720, 720);
            const hiRes = decodeDualFrame(hiResCtx.getImageData(0, 0, 720, 720), { fastLive: true, allowStretch: false });
            if (hiRes.publicQR) { res = hiRes; coordScale = 480 / 720; }
          }
          if (applyScanResult(res, true, coordScale)) return;
          scanTickCount++;
        }
        scanTimerId = setTimeout(scheduleScan, 160);
      };
      scheduleScan();
    } catch (err) {
      showBanner("Camera error: " + err.message, true);
    }
  });

  stopCamBtn.addEventListener("click", () => {
    stopCamera();
    statusText.textContent = "Camera stopped";
  });

  torchBtn.addEventListener("click", async () => {
    if (!stream) return;
    const track = stream.getVideoTracks()[0];
    if (!track) return;
    torchOn = !torchOn;
    try {
      await track.applyConstraints({ advanced: [{ torch: torchOn }] });
      torchBtn.textContent = `Flashlight: ${torchOn ? "On" : "Off"}`;
    } catch {
      torchBtn.style.display = "none";
    }
  });

  // -------------------------------------------------------------------------
  // Upload Screenshot / Take Photo / Drop / Paste
  // -------------------------------------------------------------------------
  function scanImageSource(source) {
    stopCamera();
    hideBanner();
    guideOverlay.style.display = "none";
    canvasWrap.classList.add("upload-mode");
    placeholder.style.display = "none";

    let srcW = source.naturalWidth || source.width;
    let srcH = source.naturalHeight || source.height;
    let scanSource = source;

    if (Math.max(srcW, srcH) > 0 && Math.max(srcW, srcH) < 350) {
      const up = document.createElement("canvas");
      const upScale = Math.ceil(720 / Math.max(srcW, srcH));
      up.width = srcW * upScale;
      up.height = srcH * upScale;
      const uctx = up.getContext("2d");
      uctx.imageSmoothingEnabled = false;
      uctx.fillStyle = "#FFFFFF";
      uctx.fillRect(0, 0, up.width, up.height);
      uctx.drawImage(source, 0, 0, up.width, up.height);
      scanSource = up;
      srcW = up.width;
      srcH = up.height;
    }

    const off = document.createElement("canvas");
    const octx = off.getContext("2d", { willReadFrequently: true });
    const attempts = [];
    for (const maxDim of [1600, 1000, 700, 480]) {
      const s = Math.min(1, maxDim / Math.max(srcW, srcH));
      attempts.push({ sx: 0, sy: 0, sw: srcW, sh: srcH, dw: Math.round(srcW * s), dh: Math.round(srcH * s), pad: 0 });
    }
    if (Math.abs(srcW - srcH) > Math.min(srcW, srcH) * 0.15) {
      const side = Math.min(srcW, srcH);
      attempts.push({ sx: (srcW - side) / 2, sy: (srcH - side) / 2, sw: side, sh: side, dw: Math.min(1000, side), dh: Math.min(1000, side), pad: 0 });
    }
    const sPad = Math.min(1, 760 / Math.max(srcW, srcH));
    attempts.push({ sx: 0, sy: 0, sw: srcW, sh: srcH, dw: Math.round(srcW * sPad), dh: Math.round(srcH * sPad), pad: 44 });

    let bestPartial = null;
    for (const a of attempts) {
      off.width = a.dw + a.pad * 2;
      off.height = a.dh + a.pad * 2;
      if (a.pad > 0) { octx.fillStyle = "#FFFFFF"; octx.fillRect(0, 0, off.width, off.height); }
      octx.drawImage(scanSource, a.sx, a.sy, a.sw, a.sh, a.pad, a.pad, a.dw, a.dh);
      const res = decodeDualFrame(octx.getImageData(0, 0, off.width, off.height), { fastLive: false, allowStretch: true });
      if (res.publicQR && !bestPartial) bestPartial = { res, a };
      if (res.hiddenResult && res.hiddenResult.decoded) {
        viewCanvas.width = off.width;
        viewCanvas.height = off.height;
        viewCtx.drawImage(off, 0, 0);
        applyScanResult(res, false, 1);
        return;
      }
    }

    const previewScale = Math.min(1, 900 / Math.max(srcW, srcH));
    viewCanvas.width = Math.round(srcW * previewScale);
    viewCanvas.height = Math.round(srcH * previewScale);
    viewCtx.drawImage(scanSource, 0, 0, viewCanvas.width, viewCanvas.height);

    if (bestPartial) {
      showBanner("Read the public URL, but couldn't read the hidden secret layer. Try a sharper PNG/screenshot or less glare.", true);
      statusText.textContent = "Layer 2 unreadable";
    } else {
      showBanner("No QR code found in this image. Try cropping closer or taking a clearer photo.", true);
      statusText.textContent = "No QR detected";
    }
  }

  function handleImageFile(file) {
    if (!file) return;
    const img = new Image();
    img.onload = () => {
      scanImageSource(img);
      URL.revokeObjectURL(img.src);
    };
    img.src = URL.createObjectURL(file);
  }

  fileInput.addEventListener("change", (e) => handleImageFile(e.target.files[0]));
  photoInput.addEventListener("change", (e) => handleImageFile(e.target.files[0]));

  dropZone.addEventListener("dragover", (e) => { e.preventDefault(); dropZone.classList.add("dragover"); });
  dropZone.addEventListener("dragleave", () => dropZone.classList.remove("dragover"));
  dropZone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropZone.classList.remove("dragover");
    handleImageFile(e.dataTransfer.files[0]);
  });

  window.addEventListener("paste", (e) => {
    for (const item of (e.clipboardData?.items || [])) {
      if (item.type.startsWith("image/")) { handleImageFile(item.getAsFile()); break; }
    }
  });

  pasteBtn.addEventListener("click", async () => {
    if (navigator.clipboard && navigator.clipboard.read) {
      try {
        const items = await navigator.clipboard.read();
        for (const item of items) {
          const imgType = item.types.find((t) => t.startsWith("image/"));
          if (imgType) { handleImageFile(await item.getType(imgType)); return; }
        }
        statusText.textContent = "No image on clipboard — copy a screenshot first.";
      } catch {
        statusText.textContent = "Press Ctrl+V / Cmd+V to paste a screenshot.";
      }
    } else {
      statusText.textContent = "Press Ctrl+V / Cmd+V to paste a screenshot.";
    }
  });
})();
