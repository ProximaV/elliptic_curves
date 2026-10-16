# Curve implementation review

## Models and findings

The prime-field implementation uses y² = x³ + ax + b over GF(p), with
integer modular arithmetic and affine addition/doubling. Its formulas are
correct for valid points over an odd prime p > 3. The binary implementation
uses y² + xy = x³ + ax² + b over GF(2^m), represented in a polynomial basis.
Here addition is XOR, multiplication reduces by the field polynomial, and
negation is (x, x+y), not (x, -y).

Fixed defects explaining failures on randomly chosen binary curves/points:

- Equal-x addition returned infinity for equal points and doubled inverse
  points. Equal points now double; distinct equal-x points sum to infinity.
- Trace was integer bit parity. It is now the sum of Frobenius powers
  x + x² + ... + x^(2^(m-1)). Bit parity is not the trace in this basis.
- Artin–Schreier solving incorrectly used a square root. Odd-degree fields
  now use half-trace after checking trace; even-degree fields solve the
  GF(2)-linear map z -> z²+z with a cached elimination basis.
- Odd-degree point recovery skipped the trace check and returned only one
  candidate, sometimes off-curve. It now returns precisely the roots.
- Unconditional scalar reduction by generator order corrupted operations
  outside that subgroup and made nG order checks vacuous. Multiplication now
  uses the actual integer, with explicit negation for negative scalars.
- Binary field parameters were unchecked and polynomial construction assumed
  exponent ordering. Construction now validates irreducibility, exponent
  structure and b != 0. Negative field representations fail instead of hanging.
- Point search could cross the field boundary while retaining an unreduced x.
  It now searches canonical coordinates and wraps at the field boundary.

Prime-field square-root recovery also missed zero for p = 1 mod 4. This is
fixed, and solve_y avoids duplicate zero roots. Existing local arithmetic
diagnostics are retained behind debug=True instead of printing during every
Pollard transition. Both membership predicates reject noncanonical coordinates.

## Pollard rho changes

The original walk had only three actual updates despite its 64 partitions,
used low x bits, started deterministically, and stopped at the first unusable
collision. Infinity was an absorbing state. Its automatic cofactor projection
changed the problem and could accept a logarithm valid only after projection.

The replacement uses salted full-coordinate hashing into a table of random
aP+bQ additions. Coefficients track the walk invariant modulo n. Infinity
participates normally. Brent cycle detection requires one transition per
iteration, compared with three for the original Floyd loop. Fresh tables and
starting coefficients restart degenerate collisions. A gcd reduction handles
bounded sets of composite-order candidates; every answer is verified against
the original inputs. The total transition budget spans all attempts.

These are correctness and algorithm-design improvements, not measured speedup
claims. Hashing, affine inversions and table construction have real costs.
For larger experiments, projective coordinates and benchmarks are sensible
next steps. Composite orders with known factorization are better approached
with subgroup decomposition before rho; that is not implemented here.

## Validation

`python -m unittest test_regressions -v` exercises every quadratic equation
over GF(8), GF(16), GF(32), and GF(64); field inverses and square roots;
seeded random binary curves; point recovery; addition, inverses, doubling,
closure and sampled associativity; prime square roots; scalar/order
regressions; seeded discrete logs on prime and composite-order groups; bad
field parameters; and the existing B-233 generator/order/multiplication vector
plus an ECDSA round trip. These tests are independent of the expensive
randomized demonstration in tests.py.

## Remaining limitations

- Prime modulus primality and the exact order of an arbitrary point are
  caller responsibilities. nP = O proves only that the order divides n.
  test_prime_order assumes n is already known prime. Rho's annihilation checks
  do not prove subgroup membership on noncyclic torsion groups.
- ECDSA still uses random.randrange in nonce generation, permits a zero nonce,
  does not retry zero r/s, and lacks complete private/public-key validation.
  Its little-endian, reduced SHA-256 message convention is not interoperable
  standard ECDSA hashing. This review did not redesign the signing API.
- Arithmetic is variable-time Python and is educational, not a production
  cryptographic implementation. Low-level point operations expect valid points.
- The even-degree solver caches a binary linear map per curve. Very large
  even-degree fields and large arbitrary polynomial validation can be costly.
- Bounded randomized rho can return None for solvable inputs. Composite
  collision candidate sets above 1024 trigger a restart instead of enumeration.

README examples also contained a wrong discrete-log example order (9735 is
correct, not 9721) and a B-163 generator paired with the wrong b coefficient;
both were corrected, along with the module import name.
