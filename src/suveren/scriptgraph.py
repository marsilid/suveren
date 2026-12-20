"""Who loads whose code: the chain of third-party scripts behind a page.

In --browser mode the browser reports which script started each script request
(render.initiator_url). That gives a graph: the site loads a tag manager, the tag
manager loads an ad network, the ad network loads three more. The owner of the site
may control the first link; a request alone doesn't prove execution or a data
transfer. Nodes are registrable domains, not necessarily different companies.
"""

from __future__ import annotations

import html
from collections import deque
from dataclasses import dataclass, field
from typing import Any

from suveren.checks import Check, Status
from suveren.cutoff import known_service
from suveren.utils import plural, registrable_domain, split_url, url_host

TITLE = "Цепочки сторонних скриптов"
GROUP_WEB = "Безопасность сайта"
SITE = "сайт"
SHOWN = 6


@dataclass(slots=True)
class Graph:
    nodes: dict[str, str] = field(default_factory=dict)  # domain -> owner label
    edges: set[tuple[str, str]] = field(default_factory=set)  # (loader, loaded)
    depth: dict[str, int] = field(default_factory=dict)

    @property
    def third_party(self) -> list[str]:
        return sorted(n for n in self.nodes if n != SITE)

    @property
    def indirect(self) -> list[str]:
        """Domains with an observed third-party loader (not inferred from a missing edge)."""
        return sorted({b for a, b in self.edges if a != SITE})

    @property
    def disconnected(self) -> list[str]:
        return sorted(n for n in self.third_party if n not in self.depth)

    def loaders(self, node: str) -> list[str]:
        return sorted(a for a, b in self.edges if b == node)

    def to_dict(self) -> dict[str, Any]:
        return {
            "nodes": [{"domain": n, "owner": o, "depth": self.depth.get(n)} for n, o in
                      sorted(self.nodes.items())],
            "edges": sorted([a, b] for a, b in self.edges),
        }  # fmt: skip


def _node(url: str, own: str) -> str | None:
    parts = split_url(url)
    host = url_host(url)
    if not host or parts is None or parts.scheme not in ("http", "https"):
        return None
    domain = registrable_domain(host)
    return SITE if domain == own else domain


def build(initiators: dict[str, str], site: str) -> Graph:
    """Script URL → loader URL ("" = HTML parser; a non-HTTP loader is unattributed)."""
    own = registrable_domain(site)
    g = Graph(nodes={SITE: site})
    for script, loader in initiators.items():
        b = _node(script, own)
        if b is None or b == SITE:
            continue
        if b not in g.nodes:
            svc = known_service(script)
            g.nodes[b] = svc.label() if svc else b
        a = _node(loader, own) if loader else SITE
        if a is None:
            continue  # retain the observed domain, not an imaginary site-to-domain edge
        if a not in g.nodes:
            svc = known_service(loader)
            g.nodes[a] = svc.label() if svc else a
        if a != b:
            g.edges.add((a, b))
    # Shortest observed distances, not "longest chains" (the graph may contain cycles).
    children: dict[str, list[str]] = {}
    for a, b in sorted(g.edges):
        children.setdefault(a, []).append(b)
    queue = deque([SITE])
    g.depth[SITE] = 0
    while queue:
        a = queue.popleft()
        for b in children.get(a, []):
            if b not in g.depth:
                g.depth[b] = g.depth[a] + 1
                queue.append(b)
    return g


def graph_check(g: Graph) -> Check:
    total = len(g.third_party)
    if not total:
        return Check(
            GROUP_WEB, TITLE, Status.OK, "В журнале нет обращений за сторонними скриптами."
        )
    indirect = g.indirect
    disconnected = g.disconnected
    if not indirect and not disconnected:
        return Check(
            GROUP_WEB,
            TITLE,
            Status.OK,
            f"Сторонних доменов в журнале: {total}. Наблюдались только прямые подключения.",
        )
    notes = [f"Сторонних доменов в журнале: {total}."]
    if indirect:

        def via(n: str) -> str:
            return ", ".join(g.nodes[a] for a in g.loaders(n) if a != SITE)

        shown = "; ".join(f"{g.nodes[n]} — через {via(n)}" for n in indirect[:SHOWN])
        more = f" и ещё {len(indirect) - SHOWN}" if len(indirect) > SHOWN else ""
        notes.append(
            f"Домены, которые запрашивал сторонний источник ({len(indirect)}): {shown}{more}."
        )
    farthest = max(g.depth.values(), default=0)
    if farthest:
        links = plural(farthest, "звено", "звена", "звеньев")
        notes.append(
            f"От сайта до самого удалённого связанного домена по кратчайшему "
            f"наблюдаемому пути: {farthest} {links}."
        )
    if disconnected:
        notes.append(
            f"Для части доменов ({len(disconnected)}) путь от сайта не установлен: "
            "его длина неизвестна."
        )
    return Check(
        GROUP_WEB,
        TITLE,
        Status.WARN if indirect else Status.UNKNOWN,
        " ".join(notes),
        "Сверьте назначение наблюдаемых связей с конфигурацией сайта и виджетов. "
        "Граф описывает запросы, а не содержимое переданных данных.",
    )


def svg(g: Graph) -> str:
    """Real links only: distance columns for rooted paths, a separate list for fragments."""
    if not g.third_party:
        return ""
    columns: dict[int, list[str]] = {}
    for n, d in sorted(g.depth.items(), key=lambda x: (x[1], x[0])):
        columns.setdefault(d, []).append(n)
    w, h, gap_x, gap_y = 210, 28, 60, 12
    pos = {
        n: (10 + d * (w + gap_x), 10 + i * (h + gap_y))
        for d, nodes in columns.items()
        for i, n in enumerate(nodes)
    }
    fragments = set(g.disconnected)
    unknown_edges = [(a, b) for a, b in sorted(g.edges) if a in fragments or b in fragments]
    mentioned = {n for edge in unknown_edges for n in edge}
    orphans = sorted(fragments - mentioned)
    width = max((x + w + 10 for x, _ in pos.values()), default=0)
    height = max((y + h + 10 for _, y in pos.values()), default=0)
    start = height + 18
    if fragments:
        width = max(width, 628)
        height = start + 24 * (len(unknown_edges) + len(orphans) + 1)
    parts = [
        f'<svg class="graph" viewBox="0 0 {width} {height}" width="100%" '
        'role="img" aria-labelledby="scriptgraph-title" aria-describedby="scriptgraph-desc">'
        '<title id="scriptgraph-title">Кто подключает сторонние скрипты</title>'
    ]
    edges_desc = [f"{g.nodes[a]} → {g.nodes[b]}" for a, b in sorted(g.edges)]
    if fragments:
        edges_desc.append(
            "Путь от сайта не установлен: " + ", ".join(g.nodes[n] for n in sorted(fragments))
        )
    parts.append(f'<desc id="scriptgraph-desc">{html.escape("; ".join(edges_desc))}</desc>')
    for a, b in sorted(g.edges):
        if a in pos and b in pos:
            x1, y1 = pos[a][0] + w, pos[a][1] + h // 2
            x2, y2 = pos[b][0], pos[b][1] + h // 2
            mid = (x1 + x2) // 2
            parts.append(f'<path d="M{x1},{y1} C{mid},{y1} {mid},{y2} {x2},{y2}" class="edge"/>')
    indirect = set(g.indirect)
    for n, (x, y) in pos.items():
        label = html.escape(g.nodes[n][:30])
        cls = "site" if n == SITE else "indirect" if n in indirect else "direct"
        parts.append(
            f'<g class="node {cls}"><rect x="{x}" y="{y}" width="{w}" height="{h}" rx="6"/>'
            f'<text x="{x + 8}" y="{y + 18}">{label}</text></g>'
        )
    if fragments:
        parts.append(f'<text x="10" y="{start}">Путь от сайта не установлен:</text>')
        labels = [f"{g.nodes[a][:30]} → {g.nodes[b][:30]}" for a, b in unknown_edges]
        labels.extend(f"{g.nodes[n][:30]} (загрузчик неизвестен)" for n in orphans)
        for i, label in enumerate(labels, 1):
            parts.append(f'<text x="18" y="{start + i * 24}">{html.escape(label)}</text>')
    parts.append("</svg>")
    return "".join(parts)
