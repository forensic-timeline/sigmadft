// Graph picture writers (PNG through a 2D canvas, SVG as text), pure drawing of a
// scene the app builds from sigma's display data. No sigma or DOM lookups here.
//
// scene = {
//   width, height,                     CSS pixels
//   background,                        CSS color, or null = transparent
//   font,                              CSS font family list
//   edges:  [{ x1, y1, x2, y2, r2, color, thickness, label, labelColor }]
//            (x2, y2) = target center, r2 = target radius: the arrow tip stops there
//   nodes:  [{ x, y, r, color, border: { color, ratio } | null }]   drawn in order
//   labels: [{ x, y, text, color, size, weight, box: { fill, line, ink, ring } | null }]
//   caption: { text, color, size } | null
//   legend:  { title, items: [{ color, text, count, ring }], panel: { fill, line, ink, soft } } | null
//            drawn as a panel at the top right; ring = color of a ring around the swatch
// }
(function (root) {
  "use strict";

  const LABEL_PAD = 6;

  // Arrow geometry of one edge: line end + head polygon, or null when the two
  // nodes overlap (nothing visible to draw)
  function arrow(e) {
    const dx = e.x2 - e.x1, dy = e.y2 - e.y1;
    const len = Math.hypot(dx, dy);
    if (len <= e.r2 + 0.5) return null;
    const ux = dx / len, uy = dy / len;
    const t = Math.max(e.thickness, 1.7);
    const headLen = 2.5 * t, headHalf = t;
    const tipX = e.x2 - ux * e.r2, tipY = e.y2 - uy * e.r2;
    const baseX = tipX - ux * headLen, baseY = tipY - uy * headLen;
    return {
      lx: baseX, ly: baseY,
      head: [[tipX, tipY], [baseX - uy * headHalf, baseY + ux * headHalf], [baseX + uy * headHalf, baseY - ux * headHalf]],
      angle: Math.atan2(dy, dx), mx: (e.x1 + tipX) / 2, my: (e.y1 + tipY) / 2,
    };
  }

  // Keep edge labels readable: never upside down
  function upright(angle) {
    if (angle > Math.PI / 2) return angle - Math.PI;
    if (angle < -Math.PI / 2) return angle + Math.PI;
    return angle;
  }

  // Legend panel at the top right: box, title and one row per item (swatch, text,
  // count right aligned). measure(text, weight, size) -> width in px
  const LG = { pad: 10, row: 18, size: 11, title: 11, swatch: 5, gap: 8, margin: 12, maxText: 42 };

  function legendLayout(scene, measure) {
    const lg = scene.legend;
    if (!lg || !lg.items.length) return null;
    const cut = (t) => (t.length > LG.maxText ? `${t.slice(0, LG.maxText - 1)}…` : t);
    const rows = lg.items.map((it) => ({ ...it, text: cut(String(it.text)), countText: it.count == null ? "" : Number(it.count).toLocaleString("en-US") }));
    const textW = Math.max(...rows.map((r) => measure(r.text, "normal", LG.size)));
    const countW = Math.max(0, ...rows.map((r) => (r.countText ? measure(r.countText, "normal", LG.size) : 0)));
    const titleW = measure(lg.title, "bold", LG.title);
    const inner = Math.max(titleW, LG.swatch * 2 + LG.gap + textW + (countW ? LG.gap * 2 + countW : 0));
    const w = inner + LG.pad * 2, h = LG.pad * 2 + LG.title + 6 + rows.length * LG.row;
    const x = scene.width - LG.margin - w, y = LG.margin;
    const top = y + LG.pad + LG.title + 6;
    return {
      x, y, w, h, title: { text: lg.title, x: x + LG.pad, y: y + LG.pad + LG.title * 0.8 },
      rows: rows.map((r, i) => {
        const cy = top + i * LG.row + LG.row / 2;
        return {
          ...r, cx: x + LG.pad + LG.swatch, cy, tx: x + LG.pad + LG.swatch * 2 + LG.gap, ty: cy + LG.size * 0.35,
          countRight: x + w - LG.pad, countW: r.countText ? measure(r.countText, "normal", LG.size) : 0,
        };
      }),
    };
  }

  // ---------------------------------------------------------------------------
  // Canvas (PNG)
  // ---------------------------------------------------------------------------
  function draw(ctx, scene) {
    const { width, height } = scene;
    if (scene.background) {
      ctx.fillStyle = scene.background;
      ctx.fillRect(0, 0, width, height);
    }
    ctx.lineCap = "butt";
    for (const e of scene.edges) {
      const a = arrow(e);
      if (!a) continue;
      ctx.strokeStyle = e.color;
      ctx.lineWidth = e.thickness;
      ctx.beginPath();
      ctx.moveTo(e.x1, e.y1);
      ctx.lineTo(a.lx, a.ly);
      ctx.stroke();
      ctx.fillStyle = e.color;
      ctx.beginPath();
      a.head.forEach(([x, y], i) => (i ? ctx.lineTo(x, y) : ctx.moveTo(x, y)));
      ctx.closePath();
      ctx.fill();
      if (e.label) {
        ctx.save();
        ctx.translate(a.mx, a.my);
        ctx.rotate(upright(a.angle));
        ctx.font = `normal ${e.labelSize || 10}px ${scene.font}`;
        ctx.fillStyle = e.labelColor;
        ctx.textAlign = "center";
        ctx.textBaseline = "bottom";
        ctx.fillText(e.label, 0, -2);
        ctx.restore();
      }
    }
    for (const n of scene.nodes) {
      ctx.beginPath();
      ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
      ctx.fillStyle = n.border ? n.border.color : n.color;
      ctx.fill();
      if (n.border) {
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r * (1 - n.border.ratio), 0, Math.PI * 2);
        ctx.fillStyle = n.color;
        ctx.fill();
      }
    }
    ctx.textAlign = "left";
    for (const l of scene.labels) {
      ctx.font = `${l.weight || "normal"} ${l.size}px ${scene.font}`;
      if (l.box) {
        const w = ctx.measureText(l.text).width + LABEL_PAD * 2, h = l.size + 8;
        ctx.beginPath();
        ctx.arc(l.nx, l.ny, l.nr + 3, 0, Math.PI * 2);
        ctx.strokeStyle = l.box.ring;
        ctx.lineWidth = 1.5;
        ctx.stroke();
        ctx.beginPath();
        ctx.roundRect(l.x, l.y - h / 2, w, h, 4);
        ctx.fillStyle = l.box.fill;
        ctx.strokeStyle = l.box.line;
        ctx.lineWidth = 1;
        ctx.fill();
        ctx.stroke();
        ctx.fillStyle = l.box.ink;
        ctx.textBaseline = "middle";
        ctx.fillText(l.text, l.x + LABEL_PAD, l.y + 0.5);
      } else {
        ctx.fillStyle = l.color;
        ctx.textBaseline = "alphabetic";
        ctx.fillText(l.text, l.x, l.y);
      }
    }
    const L = legendLayout(scene, (t, weight, size) => {
      ctx.font = `${weight === "bold" ? 600 : "normal"} ${size}px ${scene.font}`;
      return ctx.measureText(t).width;
    });
    if (L) {
      const pnl = scene.legend.panel;
      ctx.beginPath();
      ctx.roundRect(L.x, L.y, L.w, L.h, 6);
      ctx.fillStyle = pnl.fill;
      ctx.strokeStyle = pnl.line;
      ctx.lineWidth = 1;
      ctx.fill();
      ctx.stroke();
      ctx.textBaseline = "alphabetic";
      ctx.textAlign = "left";
      ctx.font = `600 ${LG.title}px ${scene.font}`;
      ctx.fillStyle = pnl.ink;
      ctx.fillText(L.title.text, L.title.x, L.title.y);
      ctx.font = `normal ${LG.size}px ${scene.font}`;
      for (const r of L.rows) {
        ctx.beginPath();
        ctx.arc(r.cx, r.cy, LG.swatch, 0, Math.PI * 2);
        ctx.fillStyle = r.ring || r.color;
        ctx.fill();
        if (r.ring) {
          ctx.beginPath();
          ctx.arc(r.cx, r.cy, LG.swatch * 0.62, 0, Math.PI * 2);
          ctx.fillStyle = r.color;
          ctx.fill();
        }
        ctx.fillStyle = pnl.ink;
        ctx.fillText(r.text, r.tx, r.ty);
        if (r.countText) {
          ctx.fillStyle = pnl.soft;
          ctx.fillText(r.countText, r.countRight - r.countW, r.ty);
        }
      }
    }
    if (scene.caption) {
      const c = scene.caption;
      ctx.font = `normal ${c.size}px ${scene.font}`;
      ctx.fillStyle = c.color;
      ctx.textBaseline = "bottom";
      ctx.fillText(c.text, 10, height - 8);
    }
  }

  // PNG Blob of the scene at `scale` device pixels per CSS pixel
  function png(scene, scale = 2) {
    const canvas = document.createElement("canvas");
    canvas.width = Math.round(scene.width * scale);
    canvas.height = Math.round(scene.height * scale);
    const ctx = canvas.getContext("2d");
    ctx.scale(scale, scale);
    draw(ctx, scene);
    return new Promise((resolve, reject) => canvas.toBlob(
      (blob) => (blob ? resolve(blob) : reject(new Error("the picture is too large for a canvas"))), "image/png"));
  }

  // ---------------------------------------------------------------------------
  // SVG
  // ---------------------------------------------------------------------------
  const INVALID = /[\u0000-\u0008\u000B\u000C\u000E-\u001F￾￿]/g;
  const esc = (s) => String(s).replace(INVALID, "�").replace(/[&<>"]/g, (c) => (
    c === "&" ? "&amp;" : c === "<" ? "&lt;" : c === ">" ? "&gt;" : "&quot;"));
  const f = (v) => String(Math.round(v * 100) / 100);

  // Width of a label box in SVG: measured with a canvas, as the PNG does
  let measureCtx = null;
  function textWidth(text, font) {
    if (typeof document === "undefined") return text.length * 6;
    measureCtx = measureCtx || document.createElement("canvas").getContext("2d");
    measureCtx.font = font;
    return measureCtx.measureText(text).width;
  }

  function svg(scene) {
    const { width, height } = scene;
    const out = [
      '<?xml version="1.0" encoding="UTF-8"?>',
      `<svg xmlns="http://www.w3.org/2000/svg" width="${f(width)}" height="${f(height)}" viewBox="0 0 ${f(width)} ${f(height)}"`
        + ` font-family="${esc(scene.font)}">`,
    ];
    if (scene.background) out.push(`  <rect width="100%" height="100%" fill="${esc(scene.background)}"/>`);
    out.push('  <g id="edges">');
    for (const e of scene.edges) {
      const a = arrow(e);
      if (!a) continue;
      out.push(`    <line x1="${f(e.x1)}" y1="${f(e.y1)}" x2="${f(a.lx)}" y2="${f(a.ly)}" stroke="${esc(e.color)}" stroke-width="${f(e.thickness)}"/>`);
      out.push(`    <polygon points="${a.head.map(([x, y]) => `${f(x)},${f(y)}`).join(" ")}" fill="${esc(e.color)}"/>`);
    }
    out.push("  </g>", '  <g id="edge-labels">');
    for (const e of scene.edges) {
      if (!e.label) continue;
      const a = arrow(e);
      if (!a) continue;
      const deg = (upright(a.angle) * 180) / Math.PI;
      out.push(`    <text transform="translate(${f(a.mx)} ${f(a.my)}) rotate(${f(deg)})" y="-2" text-anchor="middle"`
        + ` font-size="${e.labelSize || 10}" fill="${esc(e.labelColor)}">${esc(e.label)}</text>`);
    }
    out.push("  </g>", '  <g id="nodes">');
    for (const n of scene.nodes) {
      if (n.border) {
        out.push(`    <circle cx="${f(n.x)}" cy="${f(n.y)}" r="${f(n.r)}" fill="${esc(n.border.color)}"/>`);
        out.push(`    <circle cx="${f(n.x)}" cy="${f(n.y)}" r="${f(n.r * (1 - n.border.ratio))}" fill="${esc(n.color)}"/>`);
      } else out.push(`    <circle cx="${f(n.x)}" cy="${f(n.y)}" r="${f(n.r)}" fill="${esc(n.color)}"/>`);
    }
    out.push("  </g>", '  <g id="labels">');
    for (const l of scene.labels) {
      const weight = l.weight && l.weight !== "normal" ? ` font-weight="${l.weight}"` : "";
      if (l.box) {
        const w = textWidth(l.text, `${l.weight || "normal"} ${l.size}px ${scene.font}`) + LABEL_PAD * 2, h = l.size + 8;
        out.push(`    <circle cx="${f(l.nx)}" cy="${f(l.ny)}" r="${f(l.nr + 3)}" fill="none" stroke="${esc(l.box.ring)}" stroke-width="1.5"/>`);
        out.push(`    <rect x="${f(l.x)}" y="${f(l.y - h / 2)}" width="${f(w)}" height="${f(h)}" rx="4" fill="${esc(l.box.fill)}" stroke="${esc(l.box.line)}"/>`);
        out.push(`    <text x="${f(l.x + LABEL_PAD)}" y="${f(l.y + 0.5)}" dominant-baseline="central" font-size="${l.size}"${weight} fill="${esc(l.box.ink)}">${esc(l.text)}</text>`);
      } else {
        out.push(`    <text x="${f(l.x)}" y="${f(l.y)}" font-size="${l.size}"${weight} fill="${esc(l.color)}">${esc(l.text)}</text>`);
      }
    }
    out.push("  </g>");
    const L = legendLayout(scene, (t, weight, size) => textWidth(t, `${weight === "bold" ? 600 : "normal"} ${size}px ${scene.font}`));
    if (L) {
      const pnl = scene.legend.panel;
      out.push('  <g id="legend">');
      out.push(`    <rect x="${f(L.x)}" y="${f(L.y)}" width="${f(L.w)}" height="${f(L.h)}" rx="6" fill="${esc(pnl.fill)}" stroke="${esc(pnl.line)}"/>`);
      out.push(`    <text x="${f(L.title.x)}" y="${f(L.title.y)}" font-size="${LG.title}" font-weight="600" fill="${esc(pnl.ink)}">${esc(L.title.text)}</text>`);
      for (const r of L.rows) {
        out.push(`    <circle cx="${f(r.cx)}" cy="${f(r.cy)}" r="${LG.swatch}" fill="${esc(r.ring || r.color)}"/>`);
        if (r.ring) out.push(`    <circle cx="${f(r.cx)}" cy="${f(r.cy)}" r="${f(LG.swatch * 0.62)}" fill="${esc(r.color)}"/>`);
        out.push(`    <text x="${f(r.tx)}" y="${f(r.ty)}" font-size="${LG.size}" fill="${esc(pnl.ink)}">${esc(r.text)}</text>`);
        if (r.countText) out.push(`    <text x="${f(r.countRight)}" y="${f(r.ty)}" font-size="${LG.size}" text-anchor="end" fill="${esc(pnl.soft)}">${esc(r.countText)}</text>`);
      }
      out.push("  </g>");
    }
    if (scene.caption) {
      const c = scene.caption;
      out.push(`  <text x="10" y="${f(height - 8)}" font-size="${c.size}" fill="${esc(c.color)}">${esc(c.text)}</text>`);
    }
    out.push("</svg>", "");
    return out.join("\n");
  }

  // ---------------------------------------------------------------------------
  // PDF (vector, one page; no library). 1 CSS px = 0.75 pt (96 dpi), the page is
  // the scene. Text uses the standard Helvetica fonts (WinAnsi): characters outside
  // it become "?". The content stream is Flate-compressed when the browser has
  // CompressionStream.
  // ---------------------------------------------------------------------------
  const PDF_FONT = "Helvetica, Arial, sans-serif";
  const WINANSI = {
    0x20ac: 0x80, 0x201a: 0x82, 0x0192: 0x83, 0x201e: 0x84, 0x2026: 0x85, 0x2020: 0x86, 0x2021: 0x87, 0x02c6: 0x88,
    0x2030: 0x89, 0x0160: 0x8a, 0x2039: 0x8b, 0x0152: 0x8c, 0x017d: 0x8e, 0x2018: 0x91, 0x2019: 0x92, 0x201c: 0x93,
    0x201d: 0x94, 0x2022: 0x95, 0x2013: 0x96, 0x2014: 0x97, 0x02dc: 0x98, 0x2122: 0x99, 0x0161: 0x9a, 0x203a: 0x9b,
    0x0153: 0x9c, 0x017e: 0x9e, 0x0178: 0x9f,
  };

  // Text as a PDF literal string of WinAnsi bytes (one char code per byte)
  function pdfText(text) {
    let out = "";
    for (const ch of String(text)) {
      const c = ch.codePointAt(0);
      let b = c >= 0x20 && c < 0x7f ? c : WINANSI[c] ?? (c >= 0xa0 && c <= 0xff ? c : 0x3f);
      if (b === 0x28 || b === 0x29 || b === 0x5c) out += "\\";
      out += String.fromCharCode(b);
    }
    return `(${out})`;
  }

  function rgbOf(color) {
    const s = String(color || "");
    let v = null;
    if (s.startsWith("#")) {
      const h = s.length === 4 ? s.slice(1).split("").map((c) => c + c).join("") : s.slice(1, 7);
      const n = parseInt(h, 16);
      v = [(n >> 16) & 255, (n >> 8) & 255, n & 255];
    } else {
      const m = s.match(/rgba?\(\s*([\d.]+)\s*,\s*([\d.]+)\s*,\s*([\d.]+)/);
      if (m) v = m.slice(1, 4).map(Number);
    }
    return (v || [0, 0, 0]).map((c) => (Math.round((c / 255) * 1000) / 1000).toString()).join(" ");
  }

  const K = 0.5523;   // Bézier handle of a quarter circle
  function circlePath(x, y, r) {
    const k = r * K;
    return `${f(x + r)} ${f(y)} m ${f(x + r)} ${f(y + k)} ${f(x + k)} ${f(y + r)} ${f(x)} ${f(y + r)} c `
      + `${f(x - k)} ${f(y + r)} ${f(x - r)} ${f(y + k)} ${f(x - r)} ${f(y)} c `
      + `${f(x - r)} ${f(y - k)} ${f(x - k)} ${f(y - r)} ${f(x)} ${f(y - r)} c `
      + `${f(x + k)} ${f(y - r)} ${f(x + r)} ${f(y - k)} ${f(x + r)} ${f(y)} c h`;
  }

  function roundRectPath(x, y, w, h, r) {
    const k = r * K;
    return `${f(x + r)} ${f(y)} m ${f(x + w - r)} ${f(y)} l ${f(x + w - r + k)} ${f(y)} ${f(x + w)} ${f(y + r - k)} ${f(x + w)} ${f(y + r)} c `
      + `${f(x + w)} ${f(y + h - r)} l ${f(x + w)} ${f(y + h - r + k)} ${f(x + w - r + k)} ${f(y + h)} ${f(x + w - r)} ${f(y + h)} c `
      + `${f(x + r)} ${f(y + h)} l ${f(x + r - k)} ${f(y + h)} ${f(x)} ${f(y + h - r + k)} ${f(x)} ${f(y + h - r)} c `
      + `${f(x)} ${f(y + r)} l ${f(x)} ${f(y + r - k)} ${f(x + r - k)} ${f(y)} ${f(x + r)} ${f(y)} c h`;
  }

  // Text at baseline (x, y) in screen coordinates, rotated by `angle` (radians);
  // the page is flipped (y down), so the text matrix flips the glyphs back
  function textOp(font, size, color, x, y, text, angle = 0) {
    const c = Math.cos(angle), s = Math.sin(angle);
    return `BT /${font} ${size} Tf ${rgbOf(color)} rg ${f(c)} ${f(s)} ${f(s)} ${f(-c)} ${f(x)} ${f(y)} Tm ${pdfText(text)} Tj ET`;
  }

  function pdfContent(scene) {
    const { width, height } = scene;
    const ops = [`0.75 0 0 -0.75 0 ${f(height * 0.75)} cm`, "1 J 1 j"];
    if (scene.background) ops.push(`${rgbOf(scene.background)} rg 0 0 ${f(width)} ${f(height)} re f`);
    ops.push("0 J");
    for (const e of scene.edges) {
      const a = arrow(e);
      if (!a) continue;
      const col = rgbOf(e.color);
      ops.push(`${col} RG ${f(e.thickness)} w ${f(e.x1)} ${f(e.y1)} m ${f(a.lx)} ${f(a.ly)} l S`);
      ops.push(`${col} rg ${f(a.head[0][0])} ${f(a.head[0][1])} m ${f(a.head[1][0])} ${f(a.head[1][1])} l ${f(a.head[2][0])} ${f(a.head[2][1])} l h f`);
    }
    for (const e of scene.edges) {
      if (!e.label) continue;
      const a = arrow(e);
      if (!a) continue;
      const size = e.labelSize || 10, ang = upright(a.angle);
      const w = textWidth(e.label, `normal ${size}px ${PDF_FONT}`);
      // centered on the middle of the edge, 2 px above it
      const c = Math.cos(ang), s = Math.sin(ang);
      const x = a.mx - (w / 2) * c + 2 * s, y = a.my - (w / 2) * s - 2 * c;
      ops.push(textOp("F1", size, e.labelColor, x, y, e.label, ang));
    }
    for (const n of scene.nodes) {
      if (n.border) {
        ops.push(`${rgbOf(n.border.color)} rg ${circlePath(n.x, n.y, n.r)} f`);
        ops.push(`${rgbOf(n.color)} rg ${circlePath(n.x, n.y, n.r * (1 - n.border.ratio))} f`);
      } else ops.push(`${rgbOf(n.color)} rg ${circlePath(n.x, n.y, n.r)} f`);
    }
    for (const l of scene.labels) {
      const bold = l.weight && l.weight !== "normal";
      const font = bold ? "F2" : "F1";
      if (l.box) {
        const w = textWidth(l.text, `${bold ? "bold" : "normal"} ${l.size}px ${PDF_FONT}`) + LABEL_PAD * 2, h = l.size + 8;
        ops.push(`${rgbOf(l.box.ring)} RG 1.5 w ${circlePath(l.nx, l.ny, l.nr + 3)} S`);
        ops.push(`${rgbOf(l.box.fill)} rg ${rgbOf(l.box.line)} RG 1 w ${roundRectPath(l.x, l.y - h / 2, w, h, 4)} B`);
        ops.push(textOp(font, l.size, l.box.ink, l.x + LABEL_PAD, l.y + l.size * 0.35, l.text));
      } else ops.push(textOp(font, l.size, l.color, l.x, l.y, l.text));
    }
    const L = legendLayout(scene, (t, weight, size) => textWidth(t, `${weight} ${size}px ${PDF_FONT}`));
    if (L) {
      const pnl = scene.legend.panel;
      ops.push(`${rgbOf(pnl.fill)} rg ${rgbOf(pnl.line)} RG 1 w ${roundRectPath(L.x, L.y, L.w, L.h, 6)} B`);
      ops.push(textOp("F2", LG.title, pnl.ink, L.title.x, L.title.y, L.title.text));
      for (const r of L.rows) {
        ops.push(`${rgbOf(r.ring || r.color)} rg ${circlePath(r.cx, r.cy, LG.swatch)} f`);
        if (r.ring) ops.push(`${rgbOf(r.color)} rg ${circlePath(r.cx, r.cy, LG.swatch * 0.62)} f`);
        ops.push(textOp("F1", LG.size, pnl.ink, r.tx, r.ty, r.text));
        if (r.countText) ops.push(textOp("F1", LG.size, pnl.soft, r.countRight - r.countW, r.ty, r.countText));
      }
    }
    if (scene.caption) {
      const c = scene.caption;
      ops.push(textOp("F1", c.size, c.color, 10, height - 8 - c.size * 0.22, c.text));
    }
    return ops.join("\n");
  }

  const latin1 = (s) => Uint8Array.from(s, (ch) => ch.charCodeAt(0) & 0xff);

  async function deflate(bytes) {
    if (typeof CompressionStream === "undefined") return null;
    const stream = new Blob([bytes]).stream().pipeThrough(new CompressionStream("deflate"));
    return new Uint8Array(await new Response(stream).arrayBuffer());
  }

  // Info dictionary string: ASCII only
  const infoText = (s) => `(${String(s).replace(/[^\x20-\x7e]/g, "?").replace(/[()\\]/g, "\\$&")})`;

  async function pdf(scene, { title = "Graph", subject = "" } = {}) {
    const raw = latin1(pdfContent(scene));
    const packed = await deflate(raw);
    const body = packed || raw;
    const W = f(scene.width * 0.75), H = f(scene.height * 0.75);
    const d = new Date();
    const pad = (n) => String(n).padStart(2, "0");
    const stamp = `D:${d.getUTCFullYear()}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z`;
    const objects = [
      "<< /Type /Catalog /Pages 2 0 R >>",
      "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
      `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${W} ${H}] /Contents 4 0 R /Resources << /Font << /F1 5 0 R /F2 6 0 R >> >> >>`,
      null,   // content stream, written as bytes below
      "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
      "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>",
      `<< /Title ${infoText(title)} /Subject ${infoText(subject)} /Creator (SigmaDFT) /Producer (SigmaDFT graph2web) /CreationDate (${stamp}) >>`,
    ];
    const parts = [latin1("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")];
    let offset = parts[0].length;
    const xref = [];
    objects.forEach((obj, i) => {
      xref.push(offset);
      let chunk;
      if (obj === null) {
        const head = latin1(`${i + 1} 0 obj\n<< /Length ${body.length}${packed ? " /Filter /FlateDecode" : ""} >>\nstream\n`);
        const tail = latin1("\nendstream\nendobj\n");
        chunk = new Uint8Array(head.length + body.length + tail.length);
        chunk.set(head, 0);
        chunk.set(body, head.length);
        chunk.set(tail, head.length + body.length);
      } else chunk = latin1(`${i + 1} 0 obj\n${obj}\nendobj\n`);
      parts.push(chunk);
      offset += chunk.length;
    });
    const n = objects.length + 1;
    let tail = `xref\n0 ${n}\n0000000000 65535 f \n`;
    for (const o of xref) tail += `${String(o).padStart(10, "0")} 00000 n \n`;
    tail += `trailer\n<< /Size ${n} /Root 1 0 R /Info 7 0 R >>\nstartxref\n${offset}\n%%EOF\n`;
    parts.push(latin1(tail));
    return new Blob(parts, { type: "application/pdf" });
  }

  // Size of the legend panel (for room around it), measured with `font`
  function legendSize(legend, font) {
    const L = legendLayout({ legend, width: 0 }, (t, weight, size) => textWidth(t, `${weight === "bold" ? 600 : "normal"} ${size}px ${font}`));
    return L ? { w: L.w, h: L.h, margin: LG.margin } : null;
  }

  root.GraphImage = { png, svg, pdf, draw, legendSize };
})(typeof self !== "undefined" ? self : this);
