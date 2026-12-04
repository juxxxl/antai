package antai;

import org.objectweb.asm.Attribute;
import org.objectweb.asm.ByteVector;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Label;

import java.util.Arrays;

/**
 * A raw, unknown class-file attribute: name + arbitrary content bytes, written verbatim by
 * ClassWriter (via the protected write() hook, which ASM calls when its own cachedContent is
 * null) and read back verbatim by ClassReader when an instance is passed in the Attribute[]
 * set to accept(). This is ASM 9.x's only supported way to smuggle custom attributes: the old
 * public value/isUnknown fields no longer exist.
 */
public final class RawAttr extends Attribute {

    private byte[] data;

    public RawAttr(String type) {
        super(type);
    }

    public static RawAttr of(String type, byte[] content) {
        RawAttr a = new RawAttr(type);
        a.data = Arrays.copyOf(content, content.length);
        return a;
    }

    /** Content bytes (empty if none). */
    public byte[] content() {
        return data == null ? new byte[0] : data;
    }

    @Override
    protected ByteVector write(ClassWriter cw, byte[] code, int codeLength, int maxStack, int maxLocals) {
        ByteVector v = new ByteVector();
        if (data != null) v.putByteArray(data, 0, data.length);
        return v;
    }

    @Override
    protected Attribute read(ClassReader cr, int off, int len, char[] buf, int codeAttributeOffset, Label[] labels) {
        RawAttr a = new RawAttr(type);
        a.data = Arrays.copyOf(cr.readBytes(off, len), len);
        return a;
    }

    /** Attribute set covering the fixed-name channels Weave writes, for the decode command. */
    public static Attribute[] knownSet() {
        return new Attribute[]{new RawAttr("Antai-Seal"), new RawAttr("X-Antai-Attest")};
    }

    /** Recognizes Antai-Terms-XXXXXX style randomized names too. */
    public static boolean isAntai(String t) {
        return t != null && (t.startsWith("Antai-") || t.startsWith("X-Antai") || t.startsWith("ANTAI-"));
    }
}
