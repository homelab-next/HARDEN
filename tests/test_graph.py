"""The graph: longest-path waves that do not depend on the order things were added, and a cycle that names its rules."""
import itertools
import unittest

from attackharden.graph import Cycle, Graph


def build(order):
    g = Graph()
    for a, b, rule in order:
        g.edge(a, b, "rule", rule, f"{rule}: why")
    return g


EDGES = [("a", "b", "H01"), ("b", "c", "H02"), ("a", "c", "H03"), ("c", "d", "H04"), ("x", "d", "H05")]


class Waves(unittest.TestCase):
    def test_waves_are_longest_path(self):
        waves = build(EDGES).waves()
        self.assertEqual(waves, {"a": 0, "x": 0, "b": 1, "c": 2, "d": 3})

    def test_the_same_whatever_the_order_of_insertion(self):
        want = build(EDGES).waves()
        edges = build(EDGES).edges()
        for order in itertools.permutations(EDGES):
            g = build(order)
            self.assertEqual(g.waves(), want)
            self.assertEqual(g.edges(), edges)

    def test_a_lone_node_is_in_wave_zero(self):
        g = Graph()
        g.add("alone")
        self.assertEqual(g.waves(), {"alone": 0})

    def test_ancestors(self):
        g = build(EDGES)
        self.assertEqual(g.ancestors("d"), {"a", "b", "c", "x"})
        self.assertEqual(g.ancestors("a"), set())

    def test_edges_are_sorted_dictionaries(self):
        found = build(EDGES).edges()
        self.assertEqual([(e["from"], e["to"]) for e in found], sorted((a, b) for a, b, _ in EDGES))
        self.assertEqual(set(found[0]), {"from", "to", "kind", "rule", "why"})


class Cycles(unittest.TestCase):
    def test_a_cycle_names_both_rules(self):
        g = build([("a", "b", "H10"), ("b", "a", "H11"), ("c", "a", "H12")])
        with self.assertRaises(Cycle) as caught:
            g.waves()
        self.assertIn("H10", str(caught.exception))
        self.assertIn("H11", str(caught.exception))
        self.assertNotIn("H12", str(caught.exception))

    def test_a_node_after_itself_is_a_cycle(self):
        with self.assertRaises(Cycle):
            build([("a", "a", "H01")]).waves()
