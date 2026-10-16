import hashlib
import random
import math

class EllipticCurveBase:
    def __init__(self, a, b, n):
        """Base class for elliptic curves."""
        self.a = a
        self.b = b
        self.n = n

    def find_next_point(self, x):
        size = getattr(self, "p", 1 << getattr(self, "m", 1))
        for offset in range(min(size, 0x1000)):
            i = (x + offset) % size
            y = self.solve_y(i)
            if len(y) > 0:
                newP= (i,y[0])
                if self.is_on_curve(newP) is True:
                    return newP
        return None

    def pollards_rho(self, P, Q, max_steps=10000000, num_subsets=64,
                     *, seed=None, max_restarts=32):
        """Solve Q = kP with a randomized r-adding walk and Brent cycles.

        n must be the order of P (not the full curve order). max_steps
        bounds walk transitions across all attempts; setup is additional.
        None means the bounded search failed, not that no logarithm exists.
        seed is for reproducible experiments, not cryptographic randomness.
        """
        n = self.n
        if not isinstance(n, int) or n < 2:
            raise ValueError("A subgroup order n >= 2 is required.")
        if max_steps < 0 or num_subsets < 2 or max_restarts < 0:
            raise ValueError("Invalid walk budget, subset count, or restart limit.")
        if P is None or not self.is_on_curve(P) or not self.is_on_curve(Q):
            raise ValueError("P must be nonidentity and both points must be on the curve.")
        if self.scalar_mult(n, P) is not None or self.scalar_mult(n, Q) is not None:
            raise ValueError("The supplied n does not annihilate P and Q.")
        if Q is None:
            return 0
        if Q == P:
            return 1
        rng = random.Random(seed)
        remaining = max_steps
        width = ((getattr(self, 'p', 1 << getattr(self, 'm', 1))).bit_length() + 7) // 8
        for _ in range(max_restarts + 1):
            if remaining == 0:
                break
            salt = rng.getrandbits(128).to_bytes(16, 'big')
            jumps = []
            for _ in range(num_subsets):
                da, db = rng.randrange(n), rng.randrange(n)
                jump = self.point_add(self.scalar_mult(da, P), self.scalar_mult(db, Q))
                if jump is None:
                    da, db, jump = 1, 0, P
                jumps.append((jump, da, db))
            a, b = rng.randrange(n), rng.randrange(n)
            X = self.point_add(self.scalar_mult(a, P), self.scalar_mult(b, Q))
            anchor, A, B = X, a, b
            power, length = 1, 0
            while remaining:
                encoded = b'\x00' if X is None else (b'\x01' +
                    X[0].to_bytes(width, 'big') + X[1].to_bytes(width, 'big'))
                subset = int.from_bytes(hashlib.blake2s(encoded, key=salt,
                                        digest_size=8).digest(), 'big') % num_subsets
                jump, da, db = jumps[subset]
                X = self.point_add(X, jump)
                a, b = (a + da) % n, (b + db) % n
                remaining -= 1
                length += 1
                if X == anchor:
                    r, t = (a - A) % n, (B - b) % n
                    divisor = math.gcd(t, n)
                    # Composite orders give a congruence with multiple candidates.
                    # Bound enumeration; a fresh walk may give a better collision.
                    if t and r % divisor == 0 and divisor <= 1024:
                        modulus = n // divisor
                        k0 = (r // divisor * pow(t // divisor, -1, modulus)) % modulus
                        for j in range(divisor):
                            k = k0 + j * modulus
                            if self.scalar_mult(k, P) == Q:
                                return k
                    break
                if length == power:
                    anchor, A, B = X, a, b
                    power *= 2
                    length = 0
        return None

    # Common methods that can be shared or overridden by subclasses
    def is_on_curve(self, P):
        raise NotImplementedError("Must be implemented by subclass.")

    def point_add(self, P, Q):
        raise NotImplementedError("Must be implemented by subclass.")

    def point_double(self, P):
        raise NotImplementedError("Must be implemented by subclass.")

    def scalar_mult(self, k, P):
        """Integer multiplication without assuming P belongs to the n-subgroup."""
        if k < 0:
            return self.scalar_mult(-k, self.point_neg(P))
        result = None
        while k:
            if k & 1:
                result = self.point_add(result, P)
            k >>= 1
            if k:
                P = self.point_double(P)
        return result

    def point_neg(self, P):
        raise NotImplementedError("Must be implemented by subclass.")

    def solve_y(self, x):
        raise NotImplementedError("Must be implemented by subclass.")

    def _mess_to_bytes(self, message):
        if isinstance(message, str):
            data_bytes = message.encode('utf-8')
        elif isinstance(message, int):
            hex_string = hex(message)[2:]
            if len(hex_string) % 2 != 0:  # Check if the length is odd
                hex_string = '0' + hex_string
            data_bytes = bytes.fromhex(hex_string)
        elif isinstance(message, bytes):
            data_bytes = message
        else:
            raise TypeError("Input must be of type int, str, or bytes.")

        return data_bytes

    def _gen_nonce(self, message, d):
        nonce_hash = hashlib.new('sha256')
        nonce_hash.update(self._mess_to_bytes(random.randrange(2,self.n-1)))
        nonce_hash.update(self._mess_to_bytes(message))
        nonce_hash.update(self._mess_to_bytes(d))
        return int.from_bytes(nonce_hash.digest(),"little", signed=False)  % self.n

    def _hash_message(self,message):

        mess_hash = hashlib.new('sha256')
        mess_hash.update(self._mess_to_bytes(message))
        return int.from_bytes(mess_hash.digest(), "little", signed=False) % self.n

    def ecdsa_sign(self, message, d, k=None):
        """
        Generate an ECDSA signature.
        :param curve: The elliptic curve.
        :param message: The message as a string.
        :param d: The private key.
        :param k: A random nonce, should be unique and secret for each signature.
        :return: A tuple (r, s) representing the signature.
        """
        n = self.n
        e = self._hash_message(message)
        #print("Message: " +  hex(e))
        #print("N: " + hex(self.n))
        # Calculate r

        if k is None:
            #generate a good nonce (you should probably always use this)
            nonce = self._gen_nonce(message,d)
        else:
            nonce = k
        #print("Nonce = " + hex(nonce))
        x1, y1 = self.scalar_mult(nonce, self.G)
        r = x1 % n
        #print("r = " + hex(r) + " x1 = " + hex(x1))
        if r == 0:
            raise ValueError("r cannot be zero")

        # Calculate s
        k_inv = inverse_mod(nonce, n)
        #print("inv_k: " + hex(k_inv))
        s = (k_inv * (e + d * r)) % n
        if s == 0:
            raise ValueError("s cannot be zero")

        return (r, s)

    def ecdsa_verify(self, message, signature, Q):
        """
        Verify an ECDSA signature.
        :param message: The message as a string.
        :param signature: A tuple (r, s).
        :param Q: The public key point on the curve.
        :return: True if the signature is valid, False otherwise.
        """
        r, s = signature
        n = self.n

        if not (1 <= r < n and 1 <= s < n):
            print("extra weird error, something is wrong")
            return False

        # Convert the message to an integer e
        e = self._hash_message(message)
        #print("Verify Message: " + hex(e))
        w = inverse_mod(s, n)
        #print("w= " + hex(w))
        u1 = (e * w) % n
        u2 = (r * w) % n

        # Calculate point (x1, y1) = u1 * G + u2 * Q
        point1 = self.scalar_mult(u1, self.G)
        point2 = self.scalar_mult(u2, Q)
        point = self.point_add(point1, point2)

        if point is None:
            print("Point is none, that's bad, mkay")
            return False

        x1, y1 = point
        result = (r % n) == (x1 % n)
        #if result is False:
            #print("r = " + hex(r) + " and x1 = " + hex(x1))
        return result

class BinaryFieldEllipticCurve(EllipticCurveBase):
    def __init__(self, m, poly_coeffs, a, b, n=None, G=None, h=None):
        super().__init__(a, b, n)
        self.m = m
        if not isinstance(m, int) or m < 1:
            raise ValueError("m must be a positive integer.")
        self.poly_coeffs = tuple(poly_coeffs)
        if (len(set(self.poly_coeffs)) != len(self.poly_coeffs)
                or m not in self.poly_coeffs or 0 not in self.poly_coeffs
                or any(not isinstance(k, int) or k < 0 or k > m for k in self.poly_coeffs)):
            raise ValueError("Polynomial exponents must be unique and include m and 0.")
        self._modulus = sum(1 << k for k in self.poly_coeffs)
        # Irreducibility: gcd(X^(2^i)-X, f)=1 for i<=m/2, and X^(2^m)=X.
        x = self._reduce(2)
        power = x
        for i in range(1, m + 1):
            power = self.field_mul(power, power)
            if i <= m // 2:
                u, v = power ^ x, self._modulus
                while v:
                    while u and u.bit_length() >= v.bit_length():
                        u ^= v << (u.bit_length() - v.bit_length())
                    u, v = v, u
                if u != 1:
                    raise ValueError("The field polynomial must be irreducible.")
        if power != x:
            raise ValueError("The field polynomial must be irreducible.")
        self.a, self.b = self._reduce(a), self._reduce(b)
        if self.b == 0:
            raise ValueError("A binary curve with b=0 is singular.")
        self.n = n  # Order of the base point G
        self.G = G  # Base point
        if h is not None and (not isinstance(h, int) or h < 1):
            raise ValueError("The cofactor must be a positive integer.")
        self.cofactor = h  # Unknown unless supplied; arbitrary curves need not have h=2.



    def get_irreducible_poly(self):
        """Constructs the irreducible polynomial from the exponents."""
        return self._modulus

    def _reduce(self, x):
        """Reduce a polynomial x modulo the irreducible polynomial."""
        if x < 0:
            raise ValueError("Binary polynomial representations must be nonnegative.")
        modulus = self.get_irreducible_poly()
        while x.bit_length() > self.m:
            x ^= modulus << (x.bit_length() - self.m - 1)
        return x

    def field_add(self, x, y):
        """Addition in GF(2^m) is XOR."""
        return x ^ y

    def field_mul(self, x, y):
        """Multiplication in GF(2^m) with reduction modulo the irreducible polynomial."""
        x, y = self._reduce(x), self._reduce(y)
        result = 0
        while y:
            if y & 1:
                result ^= x
            y >>= 1
            x = self._reduce(x << 1)
        return self._reduce(result)

    def field_inv(self, x):
        """Multiplicative inverse in GF(2^m) using Extended Euclidean Algorithm."""
        modulus = self.get_irreducible_poly()
        u, v = self._reduce(x), modulus
        g1, g2 = 1, 0
        while u != 0:
            if u.bit_length() < v.bit_length():
                u, v = v, u
                g1, g2 = g2, g1
            j = u.bit_length() - v.bit_length()
            u ^= v << j
            g1 ^= g2 << j
            u = self._reduce(u)
            g1 = self._reduce(g1)
        if v != 1:
            raise ZeroDivisionError("No inverse exists for this element.")
        return self._reduce(g2)

    def field_div(self, x, y):
        """Division in GF(2^m): x / y."""
        y_inv = self.field_inv(y)
        return self.field_mul(x, y_inv)

    def field_sqrt(self, x):
        """Compute the square root of x in GF(2^m)."""
        result = x
        for _ in range(self.m - 1):
            result = self.field_mul(result, result)
        return result

    def is_on_curve(self, P):
        if P is None:
            return True  # Point at infinity
        x, y = P
        if not (0 <= x < (1 << self.m) and 0 <= y < (1 << self.m)):
            return False
        lhs = self.field_add(self.field_mul(y, y), self.field_mul(x, y))
        rhs = self.field_add(
            self.field_mul(x, self.field_mul(x, x)),
            self.field_add(self.field_mul(self.a, self.field_mul(x, x)), self.b),
        )
        return lhs == rhs

    def point_add(self, P, Q):
        if P is None:
            return Q
        if Q is None:
            return P

        x1, y1 = P
        x2, y2 = Q

        if x1 == x2:
            if y1 == y2:
                return self.point_double(P)
            return None  # The inverse is (x, x + y).

        # Compute lambda = (y1 + y2) / (x1 + x2)
        numerator = self.field_add(y1, y2)
        denominator = self.field_add(x1, x2)
        if denominator == 0:
            return None  # Vertical line, point at infinity
        lambda_ = self.field_div(numerator, denominator)

        # Compute x3 = lambda^2 + lambda + x1 + x2 + a
        x3 = self.field_add(
            self.field_add(
                self.field_mul(lambda_, lambda_), lambda_
            ), self.field_add(x1, x2)
        )
        x3 = self.field_add(x3, self.a)

        # Compute y3 = lambda * (x1 + x3) + x3 + y1
        y3 = self.field_add(
            self.field_mul(lambda_, self.field_add(x1, x3)), x3
        )
        y3 = self.field_add(y3, y1)

        return (self._reduce(x3), self._reduce(y3))

    def point_double(self, P):
        if P is None:
            return None

        x1, y1 = P

        if x1 == 0:
            return None  # Point at infinity

        # Compute lambda = x1 + y1 / x1
        lambda_ = self.field_add(x1, self.field_div(y1, x1))

        # Compute x3 = lambda^2 + lambda + a
        x3 = self.field_add(
            self.field_add(
                self.field_mul(lambda_, lambda_), lambda_
            ), self.a
        )

        # Compute y3 = x1^2 + (lambda + 1) * x3
        lambda_plus_1 = self.field_add(lambda_, 1)
        x1_squared = self.field_mul(x1, x1)
        y3 = self.field_add(
            x1_squared, self.field_mul(lambda_plus_1, x3)
        )

        return (self._reduce(x3), self._reduce(y3))

    def point_neg(self, P):
        return None if P is None else (P[0], P[0] ^ P[1])

    def solve_quadratic_simple(self, c):
        return self.solve_artin_schreier(c)

    def solve_artin_schreier(self, beta):
        """Solve z^2 + z = beta using half-trace or a binary linear map."""
        beta = self._reduce(beta)
        if self.trace(beta):
            return []
        if self.m % 2:
            z = self.half_trace(beta)
        else:
            # Cache an elimination basis for the GF(2)-linear map z -> z^2+z.
            if not hasattr(self, '_quadratic_basis'):
                basis = {}
                for i in range(self.m):
                    preimage = 1 << i
                    value = self.field_mul(preimage, preimage) ^ preimage
                    while value:
                        pivot = value.bit_length() - 1
                        if pivot not in basis:
                            basis[pivot] = (value, preimage)
                            break
                        v, u = basis[pivot]
                        value, preimage = value ^ v, preimage ^ u
                self._quadratic_basis = basis
            value, z = beta, 0
            while value:
                v, u = self._quadratic_basis[value.bit_length() - 1]
                value, z = value ^ v, z ^ u
        return [z, z ^ 1]

    def solve_quadratic(self, p, q):
        """
        Solve y^2 + p y + q = 0 in GF(2^m).
        Returns a list of solutions y.
        """
        p, q = self._reduce(p), self._reduce(q)
        if p == 0:
            # Equation simplifies to y^2 = q
            y = self.field_sqrt(q)
            if y is not None:
                return [y]
            else:
                return []
        else:
            # Compute beta = q / p^2
            p_inv = self.field_inv(p)
            p_inv_squared = self.field_mul(p_inv, p_inv)
            beta = self.field_mul(q, p_inv_squared)

            # Solve z^2 + z + beta = 0
            solutions_z = self.solve_artin_schreier(beta)

            # Compute y = p * z
            solutions_y = [self.field_mul(p, z) for z in solutions_z]
            return solutions_y

    def trace(self, x):
        """Compute the trace of x over GF(2), returns 0 or 1."""
        power = self._reduce(x)
        result = power
        for _ in range(1, self.m):
            power = self.field_mul(power, power)
            result ^= power
        return result

    def _sqrt(self, x):
        """Compute the square root of x in GF(2^m)."""
        result = x
        for _ in range(self.m - 1):
            result = self.field_mul(result, result)
        return result

    def half_trace(self, a):
        """
        Compute the half-trace of 'a' in GF(2^m) when m is odd.
        Returns an element x such that x^2 + x = a.
        """
        if self.m % 2 == 0:
            raise ValueError("Half-trace requires odd m.")
        result = a
        power = a
        for _ in range(1, (self.m + 1) // 2):
            # Compute power = power^{(2)^2} = power^{4}
            power = self.field_mul(power, power)  # Square
            power = self.field_mul(power, power)  # Square again
            result = self.field_add(result, power)
        return result

    def solve_y(self, x):
        """
        Solve for y given x on the elliptic curve over GF(2^m).
        The curve equation is y^2 + x y = x^3 + a x^2 + b
        """
        x = self._reduce(x)
        x2 = self.field_mul(x, x)
        c = self.field_mul(x, x2) ^ self.field_mul(self.a, x2) ^ self.b
        return self.solve_quadratic(x, c)



class PrimeFieldEllipticCurve(EllipticCurveBase):
    def __init__(self, p, a, b, n=None, G=None, *, debug=False):
        """Elliptic curve over a prime field GF(p)."""
        super().__init__(a, b, n)
        if p <= 3 or p % 2 == 0:
            raise ValueError("The short Weierstrass model requires an odd prime p > 3.")
        self.debug = debug
        self.p = p
        self.G = G  # Base point in affine coordinates
        # Ensure the curve is non-singular: 4a^3 + 27b^2 ≠ 0 mod p
        if (4 * a**3 + 27 * b**2) % p == 0:
            raise ValueError("The curve is singular!")

    def point_neg(self, P):
        return None if P is None else (P[0], -P[1] % self.p)

    def is_on_curve(self, P):
        if P is None:
            return True  # Point at infinity
        x, y = P
        if not (0 <= x < self.p and 0 <= y < self.p):
            return False
        lhs = (y * y) % self.p
        rhs = (x**3 + self.a * x + self.b) % self.p
        return lhs == rhs

    def point_add(self, P, Q):
        """Add two points P and Q on the elliptic curve over GF(p) using affine coordinates."""
        if P is None:
            return Q
        if Q is None:
            return P

        p = self.p
        x1, y1 = P
        x2, y2 = Q

        if x1 == x2:
            if (y1 + y2) % p == 0:
                return None  # Point at infinity
            else:
                return self.point_double(P)

        # Calculate the slope (lambda)
        inv = inverse_mod((x2 - x1) % p, p)
        if self.debug:
            print("inv = " + hex(inv))
        lam = ((y2 - y1) * inv) % p
        if self.debug:
            print("lam = " + hex(lam))
        x3 = (lam * lam - x1 - x2) % p
        y3 = (lam * (x1 - x3) - y1) % p

        return (x3, y3)

    def point_double(self, P):
        """Double a point P on the elliptic curve over GF(p) using affine coordinates."""
        if P is None:
            return None

        p = self.p
        x1, y1 = P

        if y1 == 0:
            return None  # Point at infinity

        # Calculate the slope (lambda)
        inv = inverse_mod((2 * y1) % p, p)
        if self.debug:
            print("point double inv =" + hex(inv))

        lam = ((3 * x1 * x1 + self.a) * inv) % p
        if self.debug:
            print("x=" + hex(x1))
        if self.debug:
            print("x^2 mod p= " + hex((x1*x1) %p))
        if self.debug:
            print("3x^2 mod p=" + hex((3*x1*x1) %p))
        if self.debug:
            print("3x^2 + a mod p=" + hex(((3*x1*x1) + self.a) %p))
        if self.debug:
            print("3x^2 + a  * inv mod p=" + hex(((((3*x1*x1) + self.a) %p)*inv) % p))
        if self.debug:
            print("point double lam =" + hex(lam))
        x3 = (lam * lam - 2 * x1) % p
        y3 = (lam * (x1 - x3) - y1) % p

        return (x3, y3)

    def solve_y(self, x):
        """Solve for y given x on the elliptic curve over GF(p)."""
        rhs = (x**3 + self.a * x + self.b) % self.p
        y = modular_sqrt(rhs, self.p)
        if y is None:
            return []  # No solutions
        else:
            return [y] if y == 0 else [y, (-y) % self.p]

# Helper functions
def inverse_mod(k, p):
    """Compute the modular inverse of k modulo p."""
    k = k % p
    if k == 0:
        raise ZeroDivisionError("Inverse does not exist")
    # Extended Euclidean Algorithm
    s, old_s = 0, 1
    r, old_r = p, k
    while r != 0:
        quotient = old_r // r
        old_r, r = r, (old_r - quotient * r)
        old_s, s = s, (old_s - quotient * s)
    if old_r != 1:
        raise ValueError(f"No inverse exists for {k} modulo {p}")
    return old_s % p

def modular_sqrt(a, p):
    """Compute the square root of a modulo p (p must be prime)."""
    # For p ≡ 3 mod 4
    if p % 4 == 3:
        sqrt = pow(a, (p + 1) // 4, p)
        if (sqrt * sqrt) % p == a % p:
            return sqrt
        else:
            return None
    else:
        # Use Tonelli-Shanks algorithm for general case
        return tonelli_shanks(a, p)

def tonelli_shanks(n, p):
    """Tonelli-Shanks algorithm for modular square roots."""
    n %= p
    if n == 0:
        return 0
    # Check if n is a quadratic residue modulo p
    if pow(n, (p - 1) // 2, p) != 1:
        return None  # No square root exists

    # Find Q and S such that p - 1 = Q * 2^S with Q odd
    Q = p - 1
    S = 0
    while Q % 2 == 0:
        Q //= 2
        S += 1

    # Find a quadratic non-residue z
    z = 2
    while pow(z, (p - 1) // 2, p) != p - 1:
        z += 1

    c = pow(z, Q, p)
    R = pow(n, (Q + 1) // 2, p)
    t = pow(n, Q, p)
    M = S

    while t != 1:
        # Find the smallest i such that t^{2^i} = 1
        i = 1
        temp = (t * t) % p
        while temp != 1:
            temp = (temp * temp) % p
            i += 1
            if i == M:
                return None  # Should not happen

        b = pow(c, 1 << (M - i - 1), p)
        R = (R * b) % p
        c = (b * b) % p
        t = (t * c) % p
        M = i

    if (R * R) % p == n % p:
        return R
    else:
        return None


def test_prime_order(curve, G, n):
    """
    Check that nonidentity G is annihilated by n, assuming n is prime.

    The caller must establish primality of n separately. For composite n,
    this check proves only that the order of G divides n.

    :param curve: An instance of your binary elliptic curve class.
    :param G: The proposed base point on the curve (x, y).
    :param n: The integer that is claimed to be the order of G.
    :return: True if G indeed has order n, False otherwise.
    """
    # 1) Quick check: G should be on the curve and G != None
    if G is None or not curve.is_on_curve(G):
        print("Point is either None or not on the curve.")
        return False

    # 2) Check nG == None (point at infinity)
    nG = curve.scalar_mult(n, G)
    if nG is not None:
        # If nG != None, then order is not n
        print("n * G != identity => G does not have order n.")
        return False

    # 3) Since n is prime, the only smaller divisor to check is 1:
    #    - G != None is obviously true if G is on the curve and not the identity.
    #    - If you had prime factors of n, you'd test those.

    # 4) Additional optional checks:
    #    For a prime n, that basically suffices—
    #    if nG = None and G != None, G has order n.

    print(f"Generator Point has prime order {n:#x} on this curve.")
    return True

