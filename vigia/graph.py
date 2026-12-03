"""Grafo de dependências: menor caminho da raiz do projeto até cada pacote ("introduzido por")."""
from __future__ import annotations

from collections import deque
from collections.abc import Hashable, Iterable


def shortest_paths(edges: dict[Hashable, Iterable[Hashable]], roots: Iterable[Hashable]) -> dict:
    """BFS a partir das raízes. Devolve {nó: [ancestrais do mais externo ao pai imediato]}.

    Raízes (dependências diretas) recebem lista vazia; nós inalcançáveis ficam de fora.
    """
    paths: dict = {}
    queue = deque()
    for r in roots:
        if r not in paths:
            paths[r] = []
            queue.append(r)
    while queue:
        node = queue.popleft()
        for child in edges.get(node, ()):
            if child not in paths:
                paths[child] = paths[node] + [node]
                queue.append(child)
    return paths


def roots_without_parents(nodes: Iterable[Hashable], edges: dict) -> list:
    """Quando o manifesto não diz quais são as diretas: quem ninguém requer."""
    children = {c for cs in edges.values() for c in cs}
    return [n for n in nodes if n not in children]
