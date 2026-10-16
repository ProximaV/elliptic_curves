import random
import unittest
from elliptic_curves import BinaryFieldEllipticCurve as Binary, PrimeFieldEllipticCurve as Prime, modular_sqrt


def points(curve, size):
    return [None] + [(x, y) for x in range(size) for y in range(size) if curve.is_on_curve((x, y))]


def order(curve, p):
    q = p
    n = 1
    while q is not None:
        q = curve.point_add(q, p)
        n += 1
        if n > 1000:
            raise AssertionError('order exceeded bound')
    return n


class CurveTests(unittest.TestCase):
    def test_binary_fields_and_quadratics(self):
        for m, poly in [(3, [3, 1, 0]), (4, [4, 1, 0]), (5, [5, 2, 0]), (6, [6, 1, 0])]:
            c = Binary(m, poly, 1, 1)
            size = 1 << m
            for x in range(size):
                self.assertEqual(c.field_mul(c.field_sqrt(x), c.field_sqrt(x)), x)
                self.assertIn(c.trace(x), (0, 1))
                if x:
                    self.assertEqual(c.field_mul(x, c.field_inv(x)), 1)
                for p in range(size):
                    expected = {y for y in range(size) if c.field_mul(y, y) ^ c.field_mul(p, y) == x}
                    self.assertEqual(set(c.solve_quadratic(p, x)), expected)

    def test_binary_random_curves(self):
        rng = random.Random(714)
        for m, poly in [(3, [3, 1, 0]), (4, [4, 1, 0]), (5, [5, 2, 0])]:
            for _ in range(5):
                c = Binary(m, poly, rng.randrange(1 << m), rng.randrange(1, 1 << m))
                ps = points(c, 1 << m)
                for x in range(1 << m):
                    self.assertEqual(set(c.solve_y(x)), {p[1] for p in ps[1:] if p[0] == x})
                for p in ps:
                    self.assertEqual(c.point_add(p, p), c.point_double(p))
                    self.assertIsNone(c.point_add(p, c.point_neg(p)))
                    self.assertEqual(c.scalar_mult(-1, p), c.point_neg(p))
                    for q in ps:
                        self.assertTrue(c.is_on_curve(c.point_add(p, q)))
                        self.assertEqual(c.point_add(p, q), c.point_add(q, p))
                for _ in range(100):
                    p, q, r = [rng.choice(ps) for _ in range(3)]
                    self.assertEqual(c.point_add(c.point_add(p, q), r), c.point_add(p, c.point_add(q, r)))
                self.assertTrue(c.is_on_curve(c.find_next_point((1 << m) - 1)))

    def test_prime_roots_and_group(self):
        for prime in [5, 7, 13, 17, 19]:
            for a in range(prime):
                root = modular_sqrt(a, prime)
                roots = [x for x in range(prime) if x*x % prime == a]
                self.assertEqual(root is None, not roots)
                if roots:
                    self.assertIn(root, roots)
        c = Prime(17, 2, 2)
        ps = points(c, 17)
        for p in ps:
            self.assertEqual(c.point_add(p, p), c.point_double(p))
            self.assertIsNone(c.point_add(p, c.point_neg(p)))
            for q in ps:
                self.assertTrue(c.is_on_curve(c.point_add(p, q)))
                for r in ps:
                    self.assertEqual(c.point_add(c.point_add(p, q), r), c.point_add(p, c.point_add(q, r)))

    def test_scalar_does_not_reduce_by_generator_order(self):
        c = Binary(3, [3, 1, 0], 1, 1, n=7)
        torsion = (0, 1)
        self.assertEqual(c.scalar_mult(7, torsion), torsion)
        c = Prime(17, 2, 2, n=5)
        self.assertIsNotNone(c.scalar_mult(5, (5, 1)))
        with self.assertRaises(ValueError):
            c.pollards_rho((5, 1), (6, 3))

    def test_rho_prime_binary_composite(self):
        for c, size in [(Prime(17, 2, 2), 17), (Binary(4, [4, 1, 0], 1, 1), 16), (Binary(5, [5, 2, 0], 1, 1), 32)]:
            ps = points(c, size)[1:]
            p = max(ps, key=lambda p: order(c, p))
            c.n = order(c, p)
            for seed in range(4):
                for k in range(c.n):
                    q = c.scalar_mult(k, p)
                    found = c.pollards_rho(p, q, max_steps=3000, num_subsets=8, seed=seed)
                    self.assertIsNotNone(found, (c.n, k, seed))
                    self.assertEqual(c.scalar_mult(found, p), q)
            self.assertIsNone(c.pollards_rho(p, c.scalar_mult(2, p), max_steps=0))

    def test_rho_preserves_original_problem(self):
        c = Binary(4, [4, 1, 0], 1, 1, n=2, h=2)
        p = (0, 1)
        # Cofactor projection sends both inputs to infinity and loses k.
        self.assertEqual(c.pollards_rho(p, p, seed=1), 1)
        self.assertEqual(c.pollards_rho(p, None, seed=1), 0)
        with self.assertRaises(ValueError):
            c.pollards_rho(None, p)
        with self.assertRaises(ValueError):
            c.pollards_rho(p, (0, 0))
        with self.assertRaises(ValueError):
            c.pollards_rho(p, p, num_subsets=1)

    def test_bad_binary_parameters(self):
        for poly in ([4, 2, 0], [4, 1, 1, 0], [4, 1]):
            with self.assertRaises(ValueError):
                Binary(4, poly, 1, 1)
        with self.assertRaises(ValueError):
            Binary(4, [4, 1, 0], 1, 0)
        c = Binary(4, [0, 1, 4], 1, 1)
        with self.assertRaises(ValueError):
            c.field_mul(1, -1)
        with self.assertRaises(ZeroDivisionError):
            c.field_inv(0)

    def test_b233_known_vector(self):
        c = Binary(233, [233, 74, 0], 1,
            0x066647EDE6C332C7F8C0923BB58213B333B20E9CE4281FE115F7D8F90AD,
            n=0x1000000000000000000000000000013E974E72F8A6922031D2603CFE0D7)
        g = (0x0FAC9DFCBAC8313BB2139F1BB755FEF65BC391F8B36F8F8EB7371FD558B,
             0x1006A08A41903350678E58528BEBF8A0BEFF867A7CA36716F7E01F81052)
        q = (0x1caeabf7c8ace883794a51be31a62798305dab82500bfe7f2b84aad4756,
             0x57640d127d93aa735797e9cec7f9a83f291959b4d0a3ba507199b03e8c)
        self.assertTrue(c.is_on_curve(g))
        self.assertIsNone(c.scalar_mult(c.n, g))
        self.assertEqual(c.scalar_mult(0x7f460df4fbd2f95beb66f408a267716ce0cf97a0cbefe96fb30557ed6a, g), q)
        self.assertIn(g[1], c.solve_y(g[0]))
        c.G = g
        signature = c.ecdsa_sign('regression', 7, k=11)
        self.assertTrue(c.ecdsa_verify('regression', signature, c.scalar_mult(7, g)))


if __name__ == '__main__':
    unittest.main()
