"""The graph of a plan: steps are nodes, an edge says one step comes before another and which rule says so.

Pure and deterministic: nothing here depends on the order things were added, a hash seed or a clock.
"""


class Cycle(Exception):
    """The edges go round; the text names the rules on the cycle."""


class Graph:
    def __init__(self):
        self._nodes = set()
        self._edges = {}                       # (from, to, kind, rule) -> why

    def add(self, node):
        self._nodes.add(node)

    def edge(self, a, b, kind, rule, why):
        self._nodes.update((a, b))
        self._edges.setdefault((a, b, kind, rule), why)

    def nodes(self):
        return sorted(self._nodes)

    def edges(self):
        """Every edge as a dictionary, sorted by (from, to, kind, rule)."""
        return [{"from": a, "to": b, "kind": kind, "rule": rule, "why": self._edges[(a, b, kind, rule)]}
                for a, b, kind, rule in sorted(self._edges)]

    def _before(self):
        found = {node: set() for node in self._nodes}
        for a, b, _, _ in self._edges:
            found[b].add(a)
        return found

    def ancestors(self, node):
        before, seen, stack = self._before(), set(), [node]
        while stack:
            for earlier in before.get(stack.pop(), ()):
                if earlier not in seen:
                    seen.add(earlier)
                    stack.append(earlier)
        return frozenset(seen)

    def waves(self):
        """{node: wave}: the length of the longest path that ends at the node. Raises Cycle."""
        before = self._before()
        after = {node: set() for node in self._nodes}
        for a, b, _, _ in self._edges:
            after[a].add(b)
        waiting = {node: len(found) for node, found in before.items()}
        wave, ready, placed = {node: 0 for node in self._nodes}, sorted(n for n, k in waiting.items() if k == 0), set()
        while ready:
            node = ready.pop()
            placed.add(node)
            for later in sorted(after[node]):
                wave[later] = max(wave[later], wave[node] + 1)
                waiting[later] -= 1
                if waiting[later] == 0:
                    ready.append(later)
        if len(placed) < len(self._nodes):
            raise Cycle(self._cycle_text(sorted(self._nodes - placed), after))
        return wave

    def _cycle_text(self, stuck, after):
        """One cycle among the nodes that could not be placed, with the rules of its edges."""
        inside = set(stuck)
        path, seen = [], {}
        node = stuck[0]
        while node not in seen:                # every stuck node has a stuck predecessor: walk back until one repeats
            seen[node] = len(path)
            path.append(node)
            node = min(a for a, b, _, _ in self._edges if b == node and a in inside)
        cycle = path[seen[node]:][::-1]
        rules = sorted({rule for a, b, _, rule in self._edges
                        if a in cycle and b in cycle and cycle.index(b) == (cycle.index(a) + 1) % len(cycle)})
        return f"the order goes round through the rules {' and '.join(rules)}: {' -> '.join(cycle + cycle[:1])}"
