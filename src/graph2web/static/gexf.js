// GEXF 1.2 writer (https://gexf.net/), pure function without DOM.
//
// GEXF.write({ nodes, edges, meta, directed }) -> string
//   nodes: [{ id, label, data: { name: value }, viz: { x, y, size, r, g, b }, start }]
//   edges: [{ id, source, target, label, data, start }]
//   meta:  { creator, description, keywords }
//   start: ISO date-time from which the element exists (open ended). When any
//          element has one the graph is written as dynamic (timeformat dateTime),
//          so Gephi's timeline can play the case; elements without one always exist.
//
// Attribute types are inferred per attribute from every value: all booleans =
// boolean, all integers = long, all numbers = double, anything else = string.
// Objects and lists are written as JSON strings; null / undefined / NaN are left
// out. Characters not allowed in XML 1.0 are replaced by U+FFFD.
(function (root) {
  "use strict";

  const INVALID = /[\u0000-\u0008\u000B\u000C\u000E-\u001F￾￿]|[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g;

  function esc(text) {
    return String(text).replace(INVALID, "�").replace(/[&<>"\r\n\t]/g, (c) => (
      c === "&" ? "&amp;" : c === "<" ? "&lt;" : c === ">" ? "&gt;" : c === '"' ? "&quot;"
        : c === "\r" ? "&#13;" : c === "\n" ? "&#10;" : "&#9;"));
  }

  function usable(v) {
    return v !== null && v !== undefined && !(typeof v === "number" && !Number.isFinite(v));
  }

  function kindOf(v) {
    if (typeof v === "boolean") return "boolean";
    if (typeof v === "number") return Number.isSafeInteger(v) ? "long" : "double";
    return "string";
  }

  function merge(a, b) {
    if (!a || a === b) return b;
    if ((a === "long" && b === "double") || (a === "double" && b === "long")) return "double";
    return "string";
  }

  function text(v, type) {
    if (type !== "string") return String(v);
    return typeof v === "object" ? JSON.stringify(v) : String(v);
  }

  function collect(items) {
    const attrs = new Map();
    for (const data of items) {
      for (const [name, v] of Object.entries(data || {})) {
        if (!usable(v)) continue;
        const a = attrs.get(name);
        if (a) a.type = merge(a.type, kindOf(v));
        else attrs.set(name, { id: String(attrs.size), type: kindOf(v) });
      }
    }
    return attrs;
  }

  function attrDecl(out, cls, attrs) {
    if (!attrs.size) return;
    out.push(`    <attributes class="${cls}" mode="static">`);
    for (const [name, a] of attrs) out.push(`      <attribute id="${a.id}" title="${esc(name)}" type="${a.type}"/>`);
    out.push("    </attributes>");
  }

  function attvalues(out, indent, attrs, data) {
    const vals = Object.entries(data || {}).filter(([, v]) => usable(v));
    if (!vals.length) return;
    out.push(`${indent}<attvalues>`);
    for (const [name, v] of vals) {
      const a = attrs.get(name);
      out.push(`${indent}  <attvalue for="${a.id}" value="${esc(text(v, a.type))}"/>`);
    }
    out.push(`${indent}</attvalues>`);
  }

  const num = (v) => (Number.isFinite(v) ? String(Math.round(v * 1e4) / 1e4) : null);

  function vizLines(out, indent, viz) {
    if (!viz) return;
    const { r, g, b } = viz;
    if ([r, g, b].every(Number.isFinite)) out.push(`${indent}<viz:color r="${r}" g="${g}" b="${b}"/>`);
    if (Number.isFinite(viz.x) && Number.isFinite(viz.y)) {
      // GEXF y points up, the screen (sigma) y points down
      out.push(`${indent}<viz:position x="${num(viz.x)}" y="${num(-viz.y)}" z="0.0"/>`);
    }
    if (Number.isFinite(viz.size)) out.push(`${indent}<viz:size value="${num(viz.size)}"/>`);
  }

  function write({ nodes = [], edges = [], meta = {}, directed = true } = {}) {
    const nAttrs = collect(nodes.map((n) => n.data));
    const eAttrs = collect(edges.map((e) => e.data));
    const dynamic = nodes.some((n) => n.start) || edges.some((e) => e.start);
    const out = [
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<gexf xmlns="http://www.gexf.net/1.2draft" xmlns:viz="http://www.gexf.net/1.2draft/viz"',
      '      xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"',
      '      xsi:schemaLocation="http://www.gexf.net/1.2draft http://www.gexf.net/1.2draft/gexf.xsd" version="1.2">',
      `  <meta lastmodifieddate="${new Date().toISOString().slice(0, 10)}">`,
    ];
    for (const k of ["creator", "keywords", "description"]) {
      if (usable(meta[k]) && meta[k] !== "") out.push(`    <${k}>${esc(meta[k])}</${k}>`);
    }
    out.push("  </meta>");
    out.push(`  <graph defaultedgetype="${directed ? "directed" : "undirected"}" mode="${dynamic ? "dynamic" : "static"}"`
      + `${dynamic ? ' timeformat="dateTime"' : ""}>`);
    attrDecl(out, "node", nAttrs);
    attrDecl(out, "edge", eAttrs);
    out.push("    <nodes>");
    for (const n of nodes) {
      const start = dynamic && n.start ? ` start="${esc(n.start)}"` : "";
      out.push(`      <node id="${esc(n.id)}" label="${esc(n.label ?? n.id)}"${start}>`);
      attvalues(out, "        ", nAttrs, n.data);
      vizLines(out, "        ", n.viz);
      out.push("      </node>");
    }
    out.push("    </nodes>", "    <edges>");
    for (const e of edges) {
      const label = usable(e.label) ? ` label="${esc(e.label)}"` : "";
      const start = dynamic && e.start ? ` start="${esc(e.start)}"` : "";
      const attrs = eAttrs.size && Object.values(e.data || {}).some(usable);
      out.push(`      <edge id="${esc(e.id)}" source="${esc(e.source)}" target="${esc(e.target)}"${label}${start}${attrs ? "" : "/"}>`);
      if (attrs) {
        attvalues(out, "        ", eAttrs, e.data);
        out.push("      </edge>");
      }
    }
    out.push("    </edges>", "  </graph>", "</gexf>", "");
    return out.join("\n");
  }

  root.GEXF = { write };
})(typeof self !== "undefined" ? self : this);
