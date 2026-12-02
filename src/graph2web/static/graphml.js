// GraphML writer (http://graphml.graphdrawing.org/), pure function without DOM.
//
// GraphML.write({ nodes, edges, graph, directed }) -> string
//   nodes: [{ id, data: { name: value, ... } }]
//   edges: [{ id, source, target, data: { ... } }]
//   graph: { name: value, ... }   attributes of the graph element
//
// Each attribute name gets one <key> per domain (graph / node / edge) with a type
// inferred from every value it holds: all booleans = boolean, all integers = long,
// all numbers = double, anything else = string. Objects and lists are written as
// JSON strings (GraphML has no list type). null / undefined / NaN are left out.
// Characters not allowed in XML 1.0 (control characters of decoded payloads) are
// replaced by U+FFFD; carriage returns are kept as &#13;.
(function (root) {
  "use strict";

  const INVALID = /[\u0000-\u0008\u000B\u000C\u000E-\u001F￾￿]|[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g;

  function esc(text) {
    return String(text).replace(INVALID, "�").replace(/[&<>"\r]/g, (c) => (
      c === "&" ? "&amp;" : c === "<" ? "&lt;" : c === ">" ? "&gt;" : c === '"' ? "&quot;" : "&#13;"));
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

  // Keys of one domain: name -> { id, type }, in first-seen order
  function collect(items, domain, prefix) {
    const keys = new Map();
    for (const item of items) {
      for (const [name, v] of Object.entries(item || {})) {
        if (!usable(v)) continue;
        const k = keys.get(name);
        if (k) k.type = merge(k.type, kindOf(v));
        else keys.set(name, { id: `${prefix}${keys.size}`, type: kindOf(v), domain });
      }
    }
    return keys;
  }

  function dataLines(out, indent, keys, data) {
    for (const [name, v] of Object.entries(data || {})) {
      if (!usable(v)) continue;
      const k = keys.get(name);
      out.push(`${indent}<data key="${k.id}">${esc(text(v, k.type))}</data>`);
    }
  }

  function write({ nodes = [], edges = [], graph = {}, directed = true } = {}) {
    const gKeys = collect([graph], "graph", "g");
    const nKeys = collect(nodes.map((n) => n.data), "node", "n");
    const eKeys = collect(edges.map((e) => e.data), "edge", "e");
    const out = [
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<graphml xmlns="http://graphml.graphdrawing.org/xmlns"',
      '         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"',
      '         xsi:schemaLocation="http://graphml.graphdrawing.org/xmlns http://graphml.graphdrawing.org/xmlns/1.0/graphml.xsd">',
    ];
    for (const keys of [gKeys, nKeys, eKeys]) {
      for (const [name, k] of keys) {
        out.push(`  <key id="${k.id}" for="${k.domain}" attr.name="${esc(name)}" attr.type="${k.type}"/>`);
      }
    }
    out.push(`  <graph id="G" edgedefault="${directed ? "directed" : "undirected"}">`);
    dataLines(out, "    ", gKeys, graph);
    for (const n of nodes) {
      out.push(`    <node id="${esc(n.id)}">`);
      dataLines(out, "      ", nKeys, n.data);
      out.push("    </node>");
    }
    for (const e of edges) {
      out.push(`    <edge id="${esc(e.id)}" source="${esc(e.source)}" target="${esc(e.target)}">`);
      dataLines(out, "      ", eKeys, e.data);
      out.push("    </edge>");
    }
    out.push("  </graph>", "</graphml>", "");
    return out.join("\n");
  }

  root.GraphML = { write };
})(typeof self !== "undefined" ? self : this);
