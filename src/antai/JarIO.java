package antai;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

/** Jar load/save. Entries keep central-directory order; per-entry comments and extra fields survive. */
public final class JarIO {
    public static class Entry {
        public String name;
        public byte[] data;
        public String comment;
        public byte[] extra;
        public long time;
        /** Write this entry STORED (uncompressed): keeps decoy license/notice text visible to `strings` on the raw jar. */
        public boolean store;
        /** Extra copies of this entry written after the real one (decoy duplicates). */
        public final List<byte[]> dups = new ArrayList<>();

        public Entry(String name, byte[] data) {
            this.name = name;
            this.data = data;
        }

        public boolean isClass() { return name.endsWith(".class") && !name.endsWith("module-info.class"); }
    }

    public final List<Entry> entries = new ArrayList<>();
    public String zipComment;

    public static JarIO load(Path p) throws IOException {
        JarIO j = new JarIO();
        try (ZipFile zf = new ZipFile(p.toFile(), StandardCharsets.UTF_8)) {
            var en = zf.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                ByteArrayOutputStream b = new ByteArrayOutputStream();
                try (var in = zf.getInputStream(e)) { in.transferTo(b); }
                Entry je = new Entry(e.getName(), b.toByteArray());
                je.comment = e.getComment();
                je.extra = e.getExtra();
                je.time = e.getTime();
                j.entries.add(je);
            }
            try { j.zipComment = zf.getComment(); } catch (Exception ignored) { }
        }
        return j;
    }

    public Entry find(String name) {
        for (Entry e : entries) if (e.name.equals(name)) return e;
        return null;
    }

    public Entry findOrCreate(String name) {
        Entry e = find(name);
        if (e == null) { e = new Entry(name, new byte[0]); entries.add(e); }
        return e;
    }

    public void add(Entry e) { entries.add(e); }

    public void write(Path out, String newComment) throws IOException {
        var parent = out.toAbsolutePath().getParent();
        if (parent != null) Files.createDirectories(parent);
        // Build into <out>.tmp, then ATOMIC_MOVE: a crash mid-write must never leave a half
        // jar at the real output path (and REPLACE_EXISTING keeps same-path rebuilds working).
        Path tmp = out.resolveSibling(out.getFileName().toString() + ".tmp");
        Files.deleteIfExists(tmp);
        // Hand-rolled zip writer: java.util.zip.ZipOutputStream refuses duplicate entry names,
        // and duplicate entries (divergent first/last-winner content) are a core decoy channel.
        try {
        try (var os = new java.io.BufferedOutputStream(Files.newOutputStream(tmp), 1 << 16)) {
            java.util.zip.CRC32 crc = new java.util.zip.CRC32();
            ByteArrayOutputStream cd = new ByteArrayOutputStream();
            long offset = 0;
            int count = 0;
            for (Entry e : entries) {
                offset += writeRaw(os, cd, crc, e.name, e.data, e.comment, e.extra, e.time, offset, e.store);
                count++;
                for (byte[] dup : e.dups) {
                    offset += writeRaw(os, cd, crc, e.name, dup, Sign.DUP_COMMENT, null, e.time + 1000, offset, true);
                    count++;
                }
            }
            long cdOffset = offset;
            os.write(cd.toByteArray());
            offset += cd.size();
            byte[] zc = newComment == null ? new byte[0] : newComment.getBytes(StandardCharsets.UTF_8);
            ByteArrayOutputStream eocd = new ByteArrayOutputStream();
            le32(eocd, 0x06054b50); le16(eocd, 0); le16(eocd, 0);
            le16(eocd, count); le16(eocd, count);
            le32(eocd, cd.size()); le32(eocd, (int) cdOffset);
            le16(eocd, zc.length);
            eocd.write(zc);
            os.write(eocd.toByteArray());
        }
        try {
            Files.move(tmp, out, java.nio.file.StandardCopyOption.REPLACE_EXISTING, java.nio.file.StandardCopyOption.ATOMIC_MOVE);
        } catch (java.nio.file.AtomicMoveNotSupportedException slowFs) {
            Files.move(tmp, out, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        }
        } catch (IOException | RuntimeException e) {
            try { Files.deleteIfExists(tmp); } catch (IOException ignored) { }
            throw e;
        }
    }

    /** One local file header + data; appends the central-directory record. Returns bytes written to the stream. */
    private static long writeRaw(java.io.OutputStream os, ByteArrayOutputStream cd, java.util.zip.CRC32 crc,
                                 String name, byte[] data, String comment, byte[] extra, long time, long offset, boolean store) throws IOException {
        byte[] nameB = name.getBytes(StandardCharsets.UTF_8);
        byte[] commB = comment == null ? new byte[0] : comment.getBytes(StandardCharsets.UTF_8);
        byte[] extraB = extra == null ? new byte[0] : extra;
        byte[] payload;
        int method;
        if (data.length == 0 || store) { payload = data; method = 0; }
        else {
            java.util.zip.Deflater d = new java.util.zip.Deflater(java.util.zip.Deflater.BEST_COMPRESSION, true); // nowrap: zip stores raw deflate
            d.setInput(data);
            d.finish();
            ByteArrayOutputStream comp = new ByteArrayOutputStream(Math.max(64, data.length / 2));
            byte[] buf = new byte[1 << 13];
            while (!d.finished()) comp.write(buf, 0, d.deflate(buf));
            d.end();
            payload = comp.toByteArray();
            method = 8;
        }
        crc.reset();
        crc.update(data);
        long crcV = crc.getValue();
        int[] td = dosDateTime(time);
        ByteArrayOutputStream lh = new ByteArrayOutputStream();
        le32(lh, 0x04034b50); le16(lh, 20); le16(lh, 0x800); le16(lh, method);   // flag: UTF-8 names
        le16(lh, td[0]); le16(lh, td[1]);
        le32(lh, crcV); le32(lh, payload.length); le32(lh, data.length);
        le16(lh, nameB.length); le16(lh, extraB.length);
        lh.write(nameB); lh.write(extraB);
        os.write(lh.toByteArray());
        os.write(payload);

        ByteArrayOutputStream c = new ByteArrayOutputStream();
        le32(c, 0x02014b50); le16(c, 20); le16(c, 20); le16(c, 0x800); le16(c, method);
        le16(c, td[0]); le16(c, td[1]);
        le32(c, crcV); le32(c, payload.length); le32(c, data.length);
        le16(c, nameB.length); le16(c, extraB.length); le16(c, commB.length);
        le16(c, 0); le16(c, 0); le32(c, 0); le32(c, (int) offset);
        c.write(nameB); c.write(extraB); c.write(commB);
        cd.write(c.toByteArray());
        return lh.size() + payload.length;
    }

    /** DOS time fields for an epoch-millis value (write format). */
    static int[] dosDateTime(long millis) {
        if (millis <= 0) return new int[]{0, (1980 - 1980 << 9) | (1 << 5) | 1};
        // Pinned to UTC on purpose: DOS timestamps are wall-clock fields, and using the JVM's
        // default zone made byte-identical seeds produce different bytes across timezones.
        java.time.LocalDateTime t = java.time.Instant.ofEpochMilli(millis)
                .atZone(java.time.ZoneOffset.UTC).toLocalDateTime();
        int year = Math.max(1980, Math.min(2107, t.getYear()));
        int dt = (t.getHour() << 11) | (t.getMinute() << 5) | (t.getSecond() / 2);
        int dd = ((year - 1980) << 9) | (t.getMonthValue() << 5) | t.getDayOfMonth();
        return new int[]{dt, dd};
    }

    /** DOS (time,date) fields for an epoch-millis value, in the writer's canonical UTC form. */
    static long[] dosFields(long millis) {
        int[] td = dosDateTime(millis);
        return new long[]{td[0], td[1]};
    }

    /**
     * Canonical on-disk value of a timestamp: the zip stores DOS time at 2-second resolution,
     * so a read-back getTime() is the DOS round-trip of what the writer was handed. The seal's
     * row hash must fold THIS value (pack-time and verify-time would otherwise disagree on
     * any odd/even second boundary).
     */
    static long dosRoundTrip(long millis) {
        if (millis <= 0) return 0;
        int[] td = dosDateTime(millis);
        int dt = td[0], dd = td[1];
        int sec = (dt & 0x1F) * 2, minute = (dt >>> 5) & 0x3F, hour = (dt >>> 11) & 0x1F;
        int day = dd & 0x1F, month = (dd >>> 5) & 0x0F, year = 1980 + ((dd >>> 9) & 0x7F);
        return java.time.LocalDateTime.of(year, Math.max(1, month), Math.max(1, day), hour, minute, sec)
                .toInstant(java.time.ZoneOffset.UTC).toEpochMilli();
    }

    static void le16(java.io.ByteArrayOutputStream o, int v) { o.write(v & 0xff); o.write((v >>> 8) & 0xff); }
    static void le32(java.io.ByteArrayOutputStream o, long v) { le16(o, (int) v); le16(o, (int) (v >>> 16)); }

    /** Build a syntactically valid extra-field block: header id + length + payload. */
    public static byte[] extraPad(int id, int size, java.util.Random rnd) {
        byte[] payload = new byte[size];
        rnd.nextBytes(payload);
        byte[] out = new byte[4 + size];
        out[0] = (byte) (id & 0xff);
        out[1] = (byte) ((id >>> 8) & 0xff);
        out[2] = (byte) (size & 0xff);
        out[3] = (byte) ((size >>> 8) & 0xff);
        System.arraycopy(payload, 0, out, 4, size);
        return out;
    }
}
