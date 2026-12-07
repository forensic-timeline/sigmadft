# src/graph2web/sampling.py

"""Summary mode of /api/graph: a sample of a large case graph.

Idea adapted from reconsgat process/attacker_tracking.py (MAX_HTTP_PER_LABEL,
https://github.com/forensic-timeline/reconsgat), without its attacker filter:

- HTTPRequest events are grouped by (IP that made the request, SigmaDFT type)
  (type "-" before detection). A group of more than K requests keeps only the
  first ceil(K/2) and the last floor(K/2) by time; the rest is replaced by one
  synthetic node  (:OmittedRequests)<-[:OMITTED]-(:IPAddress).
- Always loaded: HTTPRequests linked to a User (RELATED_TO, e.g. a web shell
  command naming a local account) and every other event (AuthEvent,
  SystemEvent, ...).
- Entities (IP, User, Page, ...) only when linked to a loaded event.
- NEXT is rebuilt between consecutive loaded events (property skipped = number
  of events left out in between).
- High-level events only on request (HighLevelEvent not in `exclude`): every
  HLE, FOLLOWED_BY, and CONTAINS to at most K member events per HLE (first /
  last by time, as above); the rest of its members is one synthetic node
  (:OmittedEvents)<-[:OMITTED]-(:HighLevelEvent). Member events chosen this way
  are loaded too.

Synthetic nodes and relationships have ids starting with "sample:" and the
property sampled = true. Nothing is written to Neo4j.
"""

from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

OMITTED = "OMITTED"


def _order(dt, eid) -> Tuple[str, int]:
    return (dt or "", eid if isinstance(eid, int) else 0)


def _keep(items: List[Any], k: int) -> Tuple[List[Any], List[Any]]:
    """(kept, omitted) of items sorted by time: first ceil(k/2) + last floor(k/2)."""
    if len(items) <= k:
        return items, []
    head, tail = k - k // 2, k // 2
    return items[:head] + (items[-tail:] if tail else []), items[head:len(items) - tail]


def sample_graph(s, k: int, exclude: Iterable[str], value: Callable[[Any], Any]) -> Dict[str, Any]:
    """Nodes, edges and summary of the sampled graph (s = a read session)."""
    ex = set(exclude)
    with_hle = "HighLevelEvent" not in ex

    # Every event in time order (light rows), for NEXT and the counts
    events = {r["id"]: (r["dt"], r["eid"]) for r in s.run(
        "MATCH (e:Event) RETURN elementId(e) AS id, e.datetime AS dt, e.event_id AS eid")}

    # 1. HTTP requests grouped by (IP, type)
    groups: Dict[Tuple[Optional[str], str], List[Tuple]] = {}
    kept = set()
    for r in s.run(
            "MATCH (e:HTTPRequest) RETURN elementId(e) AS id, e.datetime AS dt, e.event_id AS eid, "
            "coalesce(e.sigmadft_type, '-') AS type, [(ip:IPAddress)-[:REQUEST]->(e) | ip.ip] AS ips, "
            "EXISTS { MATCH (e)-[r]->(:User) WHERE type(r) = 'RELATED_TO' } AS linked"):
        if r["linked"]:
            kept.add(r["id"])
        ips = sorted(r["ips"])
        groups.setdefault((ips[0] if ips else None, r["type"]), []).append((_order(r["dt"], r["eid"]), r["id"]))
    http_total = sum(len(g) for g in groups.values())

    ip_node = {r["ip"]: r["id"] for r in s.run("MATCH (ip:IPAddress) RETURN ip.ip AS ip, elementId(ip) AS id")}
    synthetic_nodes: List[Dict] = []
    synthetic_edges: List[Dict] = []
    groups_cut = omitted_total = 0
    for (ip, typ), items in sorted(groups.items(), key=lambda kv: (kv[0][0] or "", kv[0][1])):
        items.sort()
        keep_items, omitted = _keep(items, k)
        kept.update(i for _, i in keep_items)
        omitted = [o for o in omitted if o[1] not in kept]   # linked requests stay loaded
        if not omitted:
            continue
        groups_cut += 1
        omitted_total += len(omitted)
        node_id = f"sample:requests:{ip}|{typ}"
        synthetic_nodes.append({"id": node_id, "labels": ["OmittedRequests"], "props": {
            "ip": ip, "type": typ, "omitted": len(omitted), "total": len(items),
            "first_datetime": omitted[0][0][0], "last_datetime": omitted[-1][0][0], "sampled": True}})
        if ip in ip_node:
            synthetic_edges.append({"id": f"{node_id}:edge", "type": OMITTED, "source": ip_node[ip],
                                    "target": node_id, "props": {"sampled": True}})

    # 2. every other event
    for r in s.run("MATCH (e:Event) WHERE NOT e:HTTPRequest RETURN elementId(e) AS id"):
        kept.add(r["id"])

    # 3. high-level events (on request)
    hle_nodes: List[Dict] = []
    hle_edges: List[Dict] = []
    if with_hle:
        hle_nodes = _nodes(s, "MATCH (n:HighLevelEvent) RETURN elementId(n) AS id, labels(n) AS labels, "
                              "properties(n) AS props", value)
        members: Dict[str, List[Tuple]] = {}
        for r in s.run("MATCH (h:HighLevelEvent)-[c:CONTAINS]->(e:Event) RETURN elementId(h) AS h, "
                       "elementId(e) AS e, elementId(c) AS c"):
            dt, eid = events.get(r["e"], (None, None))
            members.setdefault(r["h"], []).append((_order(dt, eid), r["e"], r["c"]))
        hle_props = {n["id"]: n["props"] for n in hle_nodes}
        for h, items in members.items():
            items.sort()
            keep_items, omitted = _keep(items, k)
            for _, e, c in keep_items:
                kept.add(e)
                hle_edges.append({"id": c, "type": "CONTAINS", "source": h, "target": e, "props": {}})
            if omitted:
                p = hle_props.get(h, {})
                node_id = f"sample:hle:{h}"
                synthetic_nodes.append({"id": node_id, "labels": ["OmittedEvents"], "props": {
                    "hle_id": p.get("hle_id"), "type": p.get("type"), "omitted": len(omitted),
                    "total": len(items), "first_datetime": omitted[0][0][0],
                    "last_datetime": omitted[-1][0][0], "sampled": True}})
                synthetic_edges.append({"id": f"{node_id}:edge", "type": OMITTED, "source": h,
                                        "target": node_id, "props": {"sampled": True}})
        hle_edges += [{"id": r["id"], "type": "FOLLOWED_BY", "source": r["s"], "target": r["t"],
                       "props": {k2: value(v) for k2, v in r["props"].items()}}
                      for r in s.run("MATCH (a:HighLevelEvent)-[r:FOLLOWED_BY]->(b) RETURN elementId(r) AS id, "
                                     "elementId(a) AS s, elementId(b) AS t, properties(r) AS props")]

    # 4. loaded events, their relationships and the entities they reach
    ids = sorted(kept)
    event_nodes = _nodes(s, "UNWIND $ids AS id MATCH (n) WHERE elementId(n) = id "
                            "RETURN elementId(n) AS id, labels(n) AS labels, properties(n) AS props", value, ids=ids)
    edges: Dict[str, Dict] = {}
    entities = set()
    for r in s.run(
            "UNWIND $ids AS id MATCH (e) WHERE elementId(e) = id "
            "MATCH (e)-[r]-(o) WHERE NOT type(r) IN ['NEXT', 'CONTAINS'] AND NOT o:Case "
            "RETURN elementId(r) AS id, type(r) AS type, elementId(startNode(r)) AS s, "
            "elementId(endNode(r)) AS t, properties(r) AS props, elementId(o) AS o, labels(o) AS ol", ids=ids):
        other_labels = set(r["ol"])
        if other_labels & ex:
            continue
        if "Event" in other_labels:
            if r["o"] not in kept:
                continue
        elif "HighLevelEvent" in other_labels:
            continue
        else:
            entities.add(r["o"])
        edges[r["id"]] = {"id": r["id"], "type": r["type"], "source": r["s"], "target": r["t"],
                          "props": {k2: value(v) for k2, v in r["props"].items()}}
    entity_nodes = _nodes(s, "UNWIND $ids AS id MATCH (n) WHERE elementId(n) = id "
                             "RETURN elementId(n) AS id, labels(n) AS labels, properties(n) AS props",
                          value, ids=sorted(entities))

    # 5. NEXT between consecutive loaded events
    order = sorted(events, key=lambda i: _order(*events[i]))
    previous, skipped = None, 0
    for i in order:
        if i not in kept:
            skipped += 1
            continue
        if previous is not None:
            edges[f"sample:next:{previous}"] = {
                "id": f"sample:next:{previous}", "type": "NEXT", "source": previous, "target": i,
                "props": {"skipped": skipped, "sampled": True} if skipped else {}}
        previous, skipped = i, 0

    for e in hle_edges:
        edges[e["id"]] = e
    for e in synthetic_edges:
        edges[e["id"]] = e
    nodes = hle_nodes + event_nodes + entity_nodes + synthetic_nodes
    http_ids = {i for items in groups.values() for _, i in items}
    summary = {"k": k, "events_total": len(events), "events_loaded": len(kept),
               "http_total": http_total, "http_loaded": len(kept & http_ids),
               "groups": len(groups), "groups_cut": groups_cut, "requests_omitted": omitted_total,
               "hle_loaded": with_hle}
    return {"nodes": nodes, "edges": list(edges.values()), "sample": summary}


def _nodes(s, query: str, value: Callable[[Any], Any], **params) -> List[Dict]:
    return [{"id": r["id"], "labels": sorted(r["labels"]),
             "props": {k: value(v) for k, v in r["props"].items()}}
            for r in s.run(query, **params)]
