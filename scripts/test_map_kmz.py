"""Synthetic route only. Run: pipenv run python -m unittest test_map_kmz"""
import random
import unittest

import map_kmz as K


class CoarsenTests(unittest.TestCase):
    def setUp(self):
        rng = random.Random(1)
        self.route = [(-122.3997, 37.7003)]
        for _ in range(300):
            lon, lat = self.route[-1]
            self.route.append((lon + rng.uniform(-0.0005, 0.002), lat - rng.uniform(-0.0005, 0.0015)))

    def test_output_is_sparse_and_on_the_grid(self):
        out = K.coarsen(self.route)
        self.assertGreater(len(out), 10)
        self.assertLess(len(out), len(self.route) / 3)
        for p in out:
            for v in p:
                self.assertAlmostEqual(v / K.GRID_DEG, round(v / K.GRID_DEG), places=6)

    def test_no_input_point_survives(self):
        kept = {(round(x, 4), round(y, 4)) for x, y in self.route} & {tuple(p) for p in K.coarsen(self.route)}
        self.assertEqual(kept, set())

    def test_still_follows_the_corridor(self):
        for p in K.coarsen(self.route):
            self.assertLess(min(K.meters_between(p, q) for q in self.route), 500)

    def test_public_form_drops_everything_else(self):
        fc = K.public_fc([7, 3], "aaa01", "bbb01", "active", [("underground", self.route)])
        self.assertEqual(fc["circuit"], {"netbox_ids": [3, 7], "a_site": "aaa01",
                                         "z_site": "bbb01", "status": "active"})

    def test_short_route(self):
        self.assertGreaterEqual(len(K.coarsen([(-122.0, 37.4), (-121.99, 37.4)])), 2)


if __name__ == "__main__":
    unittest.main()
