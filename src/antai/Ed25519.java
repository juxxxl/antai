package antai;

import java.math.BigInteger;
import java.security.MessageDigest;

/**
 * Minimal Ed25519 support for key EMBEDDING only: RFC 8032 says an Ed25519 private key is a
 * 32-byte seed, and the JDK's PKCS#8 parser hands that seed back via EdECPrivateKey.getBytes().
 * The jar must carry the PUBLIC key so `antai verify` can run without the signer's keyring, so
 * this class derives the public point from the seed (SHA-512 + clamped scalar × base point over
 * the twisted-Edwards curve with the complete addition laws, a = -1, d = -121665/121666).
 *
 * Actual signing and verifying always go through the JDK's built-in Ed25519 provider. The
 * derivation is thereby cross-checked end-to-end: if derivePublic() were wrong, the JDK would
 * reject the signature made with it — which is exactly what the selftest asserts, alongside
 * the RFC 8032 section 7.1 seed→pub test vectors.
 */
public final class Ed25519 {

    static final BigInteger P = BigInteger.TWO.pow(255).subtract(BigInteger.valueOf(19));
    /** d = -121665 / 121666 mod p. */
    static final BigInteger D = BigInteger.valueOf(121665)
            .multiply(BigInteger.valueOf(121666).modInverse(P)).mod(P).negate().add(P).mod(P);
    static final BigInteger SQRT_M1 = BigInteger.TWO.modPow(P.subtract(BigInteger.ONE).shiftRight(2), P);
    static final BigInteger BASE_Y = BigInteger.valueOf(4)
            .multiply(BigInteger.valueOf(5).modInverse(P)).mod(P);
    static final BigInteger[] BASE = recoverBase();

    private Ed25519() { }

    /** 32-byte little-endian public point derived from the 32-byte private seed. */
    public static byte[] derivePublic(byte[] seed) {
        byte[] h = sha512(seed);
        byte[] clamped = new byte[32];
        System.arraycopy(h, 0, clamped, 0, 32);   // scalar is the FIRST half of SHA-512(seed)
        clamped[0] = (byte) (clamped[0] & 248);
        clamped[31] = (byte) ((clamped[31] & 127) | 64);
        return encode(scalarMul(leToInt(clamped), BASE));
    }

    /** SubjectPublicKeyInfo DER for an Ed25519 public point (OID 1.3.101.112). */
    public static byte[] spki(byte[] pub32) {
        byte[] head = {0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00};
        byte[] out = new byte[head.length + pub32.length];
        System.arraycopy(head, 0, out, 0, head.length);
        System.arraycopy(pub32, 0, out, head.length, pub32.length);
        return out;
    }

    // ------------------------------------------------------------------ curve math
    // Points are [X, Y, Z, T] extended twisted-Edwards coords (x = X/Z, y = Y/Z, T = xyZ).

    /** Complete addition law (a = -1): valid for every input pair, including P == Q. */
    static BigInteger[] add(BigInteger[] p, BigInteger[] q) {
        BigInteger a = p[0].multiply(q[0]).mod(P);
        BigInteger b = p[1].multiply(q[1]).mod(P);
        BigInteger c = p[3].multiply(D).mod(P).multiply(q[3]).mod(P);
        BigInteger d = p[2].multiply(q[2]).mod(P);
        BigInteger e = p[0].add(p[1]).multiply(q[0].add(q[1])).subtract(a).subtract(b).mod(P);
        BigInteger f = d.subtract(c).mod(P);
        BigInteger g = d.add(c).mod(P);
        BigInteger h = b.add(a).mod(P);                       // b - a_coord*a with a_coord = -1
        return new BigInteger[]{
                e.multiply(f).mod(P), g.multiply(h).mod(P),
                f.multiply(g).mod(P), e.multiply(h).mod(P)};
    }

    static BigInteger[] scalarMul(BigInteger k, BigInteger[] pt) {
        BigInteger[] r = {BigInteger.ZERO, BigInteger.ONE, BigInteger.ONE, BigInteger.ZERO}; // identity
        BigInteger[] q = pt;
        for (int i = 0; i < k.bitLength(); i++) {
            if (k.testBit(i)) r = add(r, q);
            q = add(q, q);
        }
        return r;
    }

    /** Little-endian 32-byte encoding with the x-sign bit in the top bit of byte 31. */
    static byte[] encode(BigInteger[] pt) {
        BigInteger zi = pt[2].modInverse(P);
        BigInteger x = pt[0].multiply(zi).mod(P);
        BigInteger y = pt[1].multiply(zi).mod(P);
        byte[] le = toLittle32(y);
        if (x.testBit(0)) le[31] |= (byte) 0x80;
        return le;
    }

    /** Base point x from its y: x² = (y²-1)/(d·y²+1); pick the even root. */
    static BigInteger[] recoverBase() {
        BigInteger y = BASE_Y;
        BigInteger y2 = y.multiply(y).mod(P);
        BigInteger x2 = y2.subtract(BigInteger.ONE)
                .multiply(D.multiply(y2).add(BigInteger.ONE).modInverse(P)).mod(P);
        BigInteger x = sqrt(x2);
        if (x == null) throw new IllegalStateException("ed25519: base point recovery failed");
        if (x.testBit(0)) x = P.subtract(x);                  // canonical x is even (and != 0)
        return new BigInteger[]{x, y, BigInteger.ONE, x.multiply(y).mod(P)};
    }

    /** x = a^((p+3)/8); fix up the two residue classes; returns null when a is not a square. */
    static BigInteger sqrt(BigInteger a) {
        BigInteger x = a.modPow(P.add(BigInteger.valueOf(3)).shiftRight(3), P);
        BigInteger x2 = x.multiply(x).mod(P);
        if (x2.equals(a)) return x;
        BigInteger mx = x.multiply(SQRT_M1).mod(P);
        if (mx.multiply(mx).mod(P).equals(a)) return mx;
        return null;
    }

    static BigInteger leToInt(byte[] b) {
        byte[] be = new byte[b.length];
        for (int i = 0; i < b.length; i++) be[i] = b[b.length - 1 - i];
        return new BigInteger(1, be);
    }

    static byte[] toLittle32(BigInteger v) {
        byte[] be = v.toByteArray();
        byte[] out = new byte[32];
        for (int i = 0; i < be.length; i++) {
            int idx = be.length - 1 - i;
            if (idx >= 0 && idx < 32) out[idx] = be[i];
        }
        return out;
    }

    static byte[] sha512(byte[] in) {
        try {
            return MessageDigest.getInstance("SHA-512").digest(in);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    static String hex(byte[] b) {
        StringBuilder s = new StringBuilder();
        for (byte x : b) s.append(String.format("%02x", x));
        return s.toString();
    }
}
