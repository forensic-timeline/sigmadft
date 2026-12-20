# src/sigmadft/analyses/actor_profile/plugin.py

"""Actor profile: what each IP address and user did in the whole case.

Actor = an IP address through REQUEST / CONNECT, a user through PERFORMED (as
sigmadft.graph writes them); its events = the events it did, each once.
Per actor:
  anomaly / unrecognized / total activities   (:Detected and not unrecognized, ...)
  first seen, last seen, active span            (times of its events, UTC)
  highest level                                 (highest rule level of its events)
  event types, user agents, services, log files (of its events, with counts)
  targets        users reached from its events by RUN_AS / RELATED_TO
  linked actors  other IP addresses / users that did the same events
  pages          pages of its events, high-level events that contain them
Every relationship of the case counts (no filters). One row per actor, ranked by
anomaly activity, then total activities, then name; details per row (the lists
with counts, at most DETAIL_MAX entries each) for the inspector of the web app.
"""

from datetime import datetime, timezone

import numpy as np

from ..base import Analysis, Table, TableColumn

# Actor and target relationships and event labels come from the graph schema
# (rules-graph/_schema.yaml: actor_relations, target_relations, events).
LEVELS = ("", "informational", "low", "medium", "high", "critical")
DETECTED, UNRECOGNIZED = 1, 4
DETAIL_MAX = 50
PAGE_NAMES = 5          # names of the top pages of each actor (the inspector shows 5)

COLUMNS = [
    TableColumn("actor", "actor", "The IP address or the user."),
    TableColumn("actor_type", "actor type", "IPAddress or User."),
    TableColumn("anomaly activity", help="Events of the actor that a rule detected.", numeric=True),
    TableColumn("unrecognized activity", help="Events of the actor that no rule detected.", numeric=True),
    TableColumn("total activities", help="All events of the actor.", numeric=True),
    TableColumn("first seen", help="Time of its first event (UTC)."),
    TableColumn("last seen", help="Time of its last event (UTC)."),
    TableColumn("active span", help="Time between its first and last event."),
    TableColumn("highest level", help="Highest rule level among its events."),
    TableColumn("top event types", help="Its three most frequent event types.", wide=True),
    TableColumn("targets", help="Users its events act on (sudo run as, users named in requests).", wide=True),
    TableColumn("linked actors", help="Other IP addresses or users of the same events.", wide=True),
    TableColumn("pages", help="Distinct pages it requested.", numeric=True),
    TableColumn("user agents", help="Distinct user agents of its requests.", numeric=True),
    TableColumn("high-level events", help="High-level events that contain its events.", numeric=True),
]


def format_time(sec: float) -> str:
    """As the web app: yyyy/mm/dd hh:mm:ss UTC, rounded to the millisecond."""
    ms = int(round(sec * 1000))
    return datetime.fromtimestamp(ms // 1000, tz=timezone.utc).strftime("%Y/%m/%d %H:%M:%S")


def format_span(sec: float) -> str:
    """The two largest units, as the web app: 1 d 4 h, 1 min 22 s, 0 s."""
    if sec < 1:
        return "0 s"
    parts, rest = [], int(np.floor(sec + 0.5))
    for unit, size in (("d", 86400), ("h", 3600), ("min", 60), ("s", 1)):
        k = rest // size
        if k or parts:
            parts.append((k, unit))
        rest -= k * size
        if len(parts) == 2:
            break
    return " ".join(f"{k} {u}" for k, u in parts if k)


def ranked(counts: dict) -> list:
    """(key, count) by count, highest first, then key."""
    return sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))


def _grouped_counts(owner, value, n_values):
    """{owner: {value: count}} of the (owner, value) pairs."""
    out: dict = {}
    if not len(owner):
        return out
    key, cnt = np.unique(owner * n_values + value, return_counts=True)
    for k, c in zip(key.tolist(), cnt.tolist()):
        out.setdefault(k // n_values, {})[k % n_values] = c
    return out


class ActorProfile(Analysis):
    name = "actor-profile"
    title = "Actor profile"
    help = "Analysis of what each IP address and user did in the case."
    category = "Graph"
    author = "SigmaDFT"
    version = "1.0"
    steps = ["Read the graph", "Profile the actors", "Write results"]
    params = []

    def run(self, ctx):
        from sigmadft.graph import schema as graph_schema
        schema = graph_schema.current()
        ctx.step(0, "Reading the case graph…")
        g, times, attrs = ctx.graph(), ctx.times(), ctx.attrs()
        n, L, R = g.n, g.labels, g.rel_types
        lab = {l: k for k, l in enumerate(L)}
        rel = {r: k for k, r in enumerate(R)}
        label = g.node_label.astype(np.int64)
        flags = g.node_flags
        src, dst, typ = g.src.astype(np.int64), g.dst.astype(np.int64), g.edge_type.astype(np.int64)
        is_event = np.zeros(len(L), dtype=bool)
        is_event[[lab[l] for l in schema.all_event_labels if l in lab]] = True
        allowed = np.zeros((len(L), max(len(R), 1)), dtype=bool)        # [label, type]: an actor relationship
        for l, rels in schema.actor_relations.items():
            for r in rels:
                if l in lab and r in rel:
                    allowed[lab[l], rel[r]] = True
        is_target = np.zeros(max(len(R), 1), dtype=bool)
        is_target[[rel[r] for r in schema.target_relations if r in rel]] = True
        is_entity = np.zeros(len(L), dtype=bool)          # targets are entity nodes
        is_entity[[lab[l] for l in schema.entities if l in lab]] = True
        page, hle = lab.get("Page", -1), lab.get("HighLevelEvent", -1)
        actors = np.flatnonzero(allowed.any(axis=1)[label])

        ctx.step(1, f"Profiling {len(actors):,} actors…", 0.0)
        # (actor, event): each event of an actor once
        m = allowed[label[src], typ] & is_event[label[dst]]
        key = np.unique(src[m] * n + dst[m])
        pv, pe = key // n, key % n
        events = np.bincount(pv, minlength=n)
        f = flags[pe]
        unrec = (f & UNRECOGNIZED) != 0
        anomaly = np.bincount(pv, weights=((f & DETECTED) != 0) & ~unrec, minlength=n)
        unrecognized = np.bincount(pv, weights=unrec, minlength=n)
        first, last = np.full(n, np.inf), np.full(n, -np.inf)
        tm = np.asarray(times.t_min)[pe]
        ok = ~np.isnan(tm)
        np.minimum.at(first, pv[ok], tm[ok])
        np.maximum.at(last, pv[ok], tm[ok])
        level = np.zeros(n, dtype=np.int64)
        np.maximum.at(level, pv, attrs.level[pe].astype(np.int64))

        def per_actor(col):
            v = col[pe].astype(np.int64)
            has = v > 0
            return _grouped_counts(pv[has], v[has], int(v.max()) + 1 if len(v) else 1)

        types, uas, svcs, lfs = (per_actor(attrs.type), per_actor(attrs.user_agent),
                                 per_actor(attrs.service), per_actor(attrs.log_file))
        ctx.progress(0.4, "Linked nodes of the events…")

        # the other ends of each event's relationships: (event, other, type, into), once per
        # (event, other, type) as the lowest relationship index (the order the web app read them)
        e_idx = np.arange(g.m, dtype=np.int64)
        into_ev = is_event[label[dst]]
        from_ev = is_event[label[src]]
        ev = np.concatenate((dst[into_ev], src[from_ev]))
        other = np.concatenate((src[into_ev], dst[from_ev]))
        rt = np.concatenate((typ[into_ev], typ[from_ev]))
        into = np.concatenate((np.ones(into_ev.sum(), bool), np.zeros(from_ev.sum(), bool)))
        eo = np.concatenate((e_idx[into_ev], e_idx[from_ev]))
        order = np.lexsort((eo, rt, other, ev))
        ev, other, rt, into = ev[order], other[order], rt[order], into[order]
        first_of = np.ones(len(ev), dtype=bool)
        first_of[1:] = (ev[1:] != ev[:-1]) | (other[1:] != other[:-1]) | (rt[1:] != rt[:-1])
        ev, other, rt, into = ev[first_of], other[first_of], rt[first_of], into[first_of]
        ol = label[other]
        linked = into & allowed[ol, rt]
        target = ~linked & is_entity[ol] & is_target[rt]
        is_page = ~linked & ~target & (ol == page)
        is_hle = ~linked & ~target & ~is_page & (ol == hle)
        cat = np.where(linked, 1, np.where(target, 2, np.where(is_page, 3, np.where(is_hle, 4, 0))))
        keep = cat > 0
        ev, other, cat = ev[keep], other[keep], cat[keep]       # still sorted by event
        off = np.zeros(n + 1, dtype=np.int64)
        np.cumsum(np.bincount(ev, minlength=n), out=off[1:])
        # join with the actor's events
        counts = off[pe + 1] - off[pe]
        total = int(counts.sum())
        pos = np.repeat(off[pe] - np.cumsum(counts) + counts, counts) + np.arange(total)
        jv, jo, jc = np.repeat(pv, counts), other[pos], cat[pos]
        mine = jo != jv
        jv, jo, jc = jv[mine], jo[mine], jc[mine]
        linked_c = _grouped_counts(jv[jc == 1], jo[jc == 1], n)
        target_c = _grouped_counts(jv[jc == 2], jo[jc == 2], n)
        page_c = _grouped_counts(jv[jc == 3], jo[jc == 3], n)
        hle_c = _grouped_counts(jv[jc == 4], jo[jc == 4], n)
        ctx.progress(0.8, "Names…")

        detected = ctx.case.get("stage") not in (None, "", "imported")
        top_pages = {v: ranked(page_c.get(v, {}))[:PAGE_NAMES] for v in actors.tolist()}
        wanted = set(actors.tolist())
        for d in (target_c, linked_c):
            for counts_of in d.values():
                wanted.update(counts_of)
        for lst in top_pages.values():
            wanted.update(k for k, _ in lst)
        wanted = sorted(wanted)
        names = dict(zip(wanted, ctx.captions(wanted))) if wanted else {}
        # "IP: 10.0.0.1", "User: root": the actor kind "ip" is written IP, else the label
        prefix = {lab[l]: ("IP" if k == "ip" else l) for l, k in schema.actor_kinds.items() if l in lab}
        actor_name = lambda i: f"{prefix.get(label[i], L[label[i]])}: {names[i]}"
        attr_name = lambda lst, k: lst[k - 1]

        rows, details = [], []
        for v in actors.tolist():
            timed = np.isfinite(first[v])
            t_rank = ranked(types.get(v, {}))
            tg, lk = ranked(target_c.get(v, {})), ranked(linked_c.get(v, {}))
            ua, sv, lf = ranked(uas.get(v, {})), ranked(svcs.get(v, {})), ranked(lfs.get(v, {}))
            rows.append({
                "_node": v, "actor": names[v], "actor_type": L[label[v]],
                "anomaly activity": int(anomaly[v]) if detected else "-",
                "unrecognized activity": int(unrecognized[v]) if detected else "-",
                "total activities": int(events[v]),
                "first seen": format_time(first[v]) if timed else "",
                "last seen": format_time(last[v]) if timed else "",
                "active span": format_span(last[v] - first[v]) if timed else "",
                "highest level": LEVELS[level[v]],
                "top event types": "; ".join(f"{attr_name(attrs.types, k)} ({c})" for k, c in t_rank[:3]),
                "targets": ", ".join(names[k] for k, _ in tg),
                "linked actors": ", ".join(actor_name(k) for k, _ in lk),
                "pages": len(page_c.get(v, {})),
                "user agents": len(ua),
                "high-level events": len(hle_c.get(v, {})),
            })
            lists = {
                "event types": [[attr_name(attrs.types, k), c] for k, c in t_rank],
                "targets": [[names[k], c] for k, c in tg],
                "linked actors": [[actor_name(k), c] for k, c in lk],
                "pages": [[names[k], c] for k, c in top_pages[v]],
                "user agents": [[attr_name(attrs.user_agents, k), c] for k, c in ua],
                "services": [[attr_name(attrs.services, k), c] for k, c in sv],
                "log files": [[attr_name(attrs.log_files, k), c] for k, c in lf],
            }
            totals = {k: len(x) for k, x in lists.items()}
            totals["pages"] = len(page_c.get(v, {}))
            details.append({
                "events": int(events[v]), "anomaly": int(anomaly[v]) if detected else None,
                "unrecognized": int(unrecognized[v]) if detected else None,
                "first": float(first[v]) if timed else None, "last": float(last[v]) if timed else None,
                "level": LEVELS[level[v]], "high-level events": len(hle_c.get(v, {})),
                "lists": {k: x[:DETAIL_MAX] for k, x in lists.items()}, "totals": totals,
            })

        num = lambda x: x if isinstance(x, int) else 0
        order = sorted(range(len(rows)), key=lambda k: (-num(rows[k]["anomaly activity"]),
                                                        -rows[k]["total activities"], rows[k]["actor"].lower(),
                                                        rows[k]["actor"]))
        rows, details = [rows[k] for k in order], [details[k] for k in order]
        ctx.step(2, "Writing results…")
        active = sum(1 for r in rows if r["total activities"])
        return Table(f"Profiled {len(rows):,} actors ({active:,} with events)", COLUMNS, rows, g,
                     details=details, actors=len(rows), active=active, detected=detected)
