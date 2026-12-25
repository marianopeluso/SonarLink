package org.sonarlink.mobile;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * SonarLink 3 audio formats (chat and transfer), byte-compatible with SonarLink desktop.
 * Pure Java (no Android imports) so it can be tested on a desktop JVM against the Python version.
 *
 * Chat frame:      SL3|&lt;kind&gt;|&lt;id2&gt;&lt;part&gt;&lt;total&gt;|&lt;slice&gt;
 *   O open text, A FSS3 password text (Base64). K and R (the RSA chat of earlier versions) are only
 *   recognized, to say that this chat is no longer available.
 * Open chat sends plain ggwave text (Waver / SonarLink 2.0 compatible).
 * Transfer:        SL3|H|&lt;type&gt;|NN|&lt;sha256&gt;, SL3|D|NN|&lt;b64&gt;, SL3|E
 *   types TXT (name NUL content, not encrypted) and FS3 (FSS3 password container of name NUL content).
 */
final class SonarCrypto {
    private SonarCrypto() { }

    static final int PROTOCOL_ID = 1;          // ggwave audible, fast
    static final int VOLUME = 80;
    static final int FRAME_TEXT_LIMIT = 120;
    static final int CHAT_SLICE = FRAME_TEXT_LIMIT - "SL3|A|ab13|".length();   // 109
    static final long CHAT_MESSAGE_TIMEOUT_MS = 40_000L;
    static final int DATA_CHARS = FRAME_TEXT_LIMIT - "SL3|D|00|".length();      // 111
    static final int MAX_DATA_FRAMES = 55;   // a 4 KB key file with a password: ~51 packets
    static final long RECEIVE_FRAME_TIMEOUT_MS = 30_000L;
    static final long PARTIAL_KEEP_MS = 30 * 60 * 1000L;
    static final int PARTIAL_MAX = 5;
    static final String TYPE_TEXT_FILE = "TXT", TYPE_FSS3 = "FS3";
    /** Types of SonarLink 3.3.5 / Mobile 0.2.7 and earlier (RSA keys, FSS2): recognized only to explain. */
    static boolean legacyType(String type) {
        return "PUB".equals(type) || "PRV".equals(type) || "FS2".equals(type);
    }

    static int frameLimit(String type) {
        return MAX_DATA_FRAMES;
    }
    private static final String ID_ALPHABET = "abcdefghijkmnpqrstuvwxyz23456789";

    static int maxFrames(char kind) {
        return kind == 'K' ? 7 : 3;
    }

    /** User-facing error with a safe message. */
    static final class SonarException extends Exception {
        SonarException(String m) { super(m); }
    }

    // ------------------------------------------------------------------ passwords

    /** Same rule as File Secure Suite 3 and SonarLink desktop: 12-128 characters. Null if acceptable. */
    static String validatePassword(char[] pw) {
        try {
            Fss3.checkPasswordPolicy(new String(pw));
            return null;
        } catch (Fss3.FssException e) {
            return e.getMessage();
        }
    }

    // ------------------------------------------------------------------ chat building

    /** Slices of at most limit UTF-8 bytes, never cut inside a character. */
    static List<String> splitTextByBytes(String text, int limit) {
        List<String> out = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        int size = 0;
        for (int i = 0; i < text.length(); ) {
            int cp = text.codePointAt(i);
            String ch = new String(Character.toChars(cp));
            int n = ch.getBytes(StandardCharsets.UTF_8).length;
            if (size + n > limit && cur.length() > 0) {
                out.add(cur.toString());
                cur.setLength(0);
                size = 0;
            }
            cur.append(ch);
            size += n;
            i += Character.charCount(cp);
        }
        if (cur.length() > 0) out.add(cur.toString());
        return out;
    }

    static List<String> b64Slices(byte[] blob, int width) {
        String e = Base64.getEncoder().encodeToString(blob);
        List<String> out = new ArrayList<>();
        for (int i = 0; i < e.length(); i += width) out.add(e.substring(i, Math.min(e.length(), i + width)));
        return out;
    }

    static final class Built {
        final String id;
        final List<String> frames;
        Built(String id, List<String> frames) { this.id = id; this.frames = frames; }
    }

    static String newMessageId() {
        byte[] r = new byte[2];
        new java.security.SecureRandom().nextBytes(r);
        return "" + ID_ALPHABET.charAt((r[0] & 0xff) % 32) + ID_ALPHABET.charAt((r[1] & 0xff) % 32);
    }

    static Built framesFor(char kind, List<String> slices) throws SonarException {
        if (slices.size() > maxFrames(kind)) {
            throw new SonarException("The message is too long. It needs " + slices.size()
                    + " packets and the limit is " + maxFrames(kind) + ". Shorten it or split it.");
        }
        String id = newMessageId();
        int total = slices.size();
        List<String> f = new ArrayList<>();
        for (int i = 0; i < total; i++) f.add("SL3|" + kind + "|" + id + (i + 1) + total + "|" + slices.get(i));
        return new Built(id, f);
    }

    /** Open chat: plain text chunks (no SL3 framing). */
    static List<String> openChunks(String text) throws SonarException {
        List<String> c = splitTextByBytes(text, FRAME_TEXT_LIMIT);
        if (c.size() > maxFrames('O')) {
            throw new SonarException("The message is too long. It needs " + c.size()
                    + " packets and the limit is " + maxFrames('O') + ". Shorten it or split it.");
        }
        return c;
    }

    static Built aesMessage(String text, char[] password) throws Exception {
        byte[] c = Fss3.encryptWithPassword(text.getBytes(StandardCharsets.UTF_8), Fss3.CONTENT_TEXT, new String(password));
        return framesFor('A', b64Slices(c, CHAT_SLICE));
    }

    static String aesOpen(byte[] blob, char[] password) throws SonarException {
        if (blob.length < 4 || blob[0] != 'F' || blob[1] != 'S' || blob[2] != 'S' || blob[3] != '3') {
            throw new SonarException("You received a message from an earlier SonarLink. The other person needs to update "
                    + "SonarLink.");
        }
        Object[] d;
        try {
            d = Fss3.decrypt(blob, new String(password));
        } catch (Fss3.WrongSecret e) {
            throw new SonarException("You received a message encrypted with a different password.");
        } catch (Exception e) {
            throw new SonarException("You received a damaged message. Ask the other person to send it again.");
        }
        if ((Integer) d[0] != Fss3.CONTENT_TEXT) throw new SonarException("You received an encrypted file. Files are received in File.");
        return new String((byte[]) d[1], StandardCharsets.UTF_8);
    }

    /** FSS3 password container overhead: 59-byte header + 16-byte tag. */
    static final int FSS3_OVERHEAD = 75;

    /** Packets a chat message needs, without encrypting it (live counter). mode: open / aes. */
    static int packetsNeeded(String text, String mode) {
        text = text.trim();
        if (text.isEmpty()) return 0;
        byte[] raw = text.getBytes(StandardCharsets.UTF_8);
        if ("open".equals(mode)) return splitTextByBytes(text, FRAME_TEXT_LIMIT).size();
        int size = FSS3_OVERHEAD + raw.length;
        int b64 = 4 * ((size + 2) / 3);
        return (b64 + CHAT_SLICE - 1) / CHAT_SLICE;
    }

    // ------------------------------------------------------------------ chat receiving

    static final class ChatEvent {
        final char kind;
        final String payload;
        ChatEvent(char k, String p) { kind = k; payload = p; }
    }

    static final class Expired {
        final char kind;
        final int got, total;
        Expired(char k, int g, int t) { kind = k; got = g; total = t; }
    }

    /** Collects frames into chat messages; ignores the echo of our own. */
    static final class ChatAssembler {
        private static final Pattern P = Pattern.compile("SL3\\|([OAKR])\\|([a-z2-9]{2})([1-9])([1-9])\\|(.*)", Pattern.DOTALL);
        private final Map<String, Entry> pending = new HashMap<>();
        final Set<String> ownIds = new HashSet<>();

        private static final class Entry {
            int total;
            final Map<Integer, String> parts = new HashMap<>();
            long time;
        }

        ChatEvent feed(String text, long now) {
            Matcher m = P.matcher(text.trim());
            if (!m.matches()) return null;
            char kind = m.group(1).charAt(0);
            String id = m.group(2);
            int part = m.group(3).charAt(0) - '0', total = m.group(4).charAt(0) - '0';
            if (ownIds.contains(id) || part > total || total > maxFrames(kind)) return null;
            String key = kind + id;
            Entry e = pending.get(key);
            if (e == null) {
                e = new Entry();
                e.total = total;
                pending.put(key, e);
            }
            e.parts.put(part, m.group(5));
            e.time = now;
            if (e.parts.size() == e.total) {
                pending.remove(key);
                StringBuilder b = new StringBuilder();
                for (int i = 1; i <= e.total; i++) {
                    String p = e.parts.get(i);
                    if (p == null) return null;
                    b.append(p);
                }
                return new ChatEvent(kind, b.toString());
            }
            return null;
        }

        List<Expired> expired(long now) {
            List<Expired> out = new ArrayList<>();
            for (Iterator<Map.Entry<String, Entry>> it = pending.entrySet().iterator(); it.hasNext(); ) {
                Map.Entry<String, Entry> me = it.next();
                if (now - me.getValue().time > CHAT_MESSAGE_TIMEOUT_MS) {
                    out.add(new Expired(me.getKey().charAt(0), me.getValue().parts.size(), me.getValue().total));
                    it.remove();
                }
            }
            return out;
        }
    }

    // ------------------------------------------------------------------ transfers

    static List<String> buildTransfer(String type, byte[] payload) throws Exception {
        List<String> slices = b64Slices(payload, DATA_CHARS);
        if (slices.size() > frameLimit(type)) {   // same limits as desktop build_frames
            throw new SonarException("This file is too large to be sent over sound. It needs " + slices.size()
                    + " packets and the limit is " + frameLimit(type) + ".");
        }
        List<String> f = new ArrayList<>();
        f.add(String.format(java.util.Locale.ROOT, "SL3|H|%s|%02d|%s", type, slices.size(), sha256Hex(payload)));
        for (int i = 0; i < slices.size(); i++) f.add(String.format(java.util.Locale.ROOT, "SL3|D|%02d|%s", i, slices.get(i)));
        f.add("SL3|E");
        return f;
    }

    // ------------------------------------------------------------------ sending files (0.2.3)

    /** Text files: at most 1 KB of content, as on the desktop (TXT_MAX_BYTES). */
    static final int TXT_MAX_BYTES = 1024;
    /** File name carried with a file, as on the desktop (NAME_MAX_BYTES). */
    static final int NAME_MAX_BYTES = 60;

    /** Port of desktop transfer_name(): base name, safe characters, at most 60 UTF-8 bytes, extension kept. */
    static String transferName(String raw) {
        String n = raw == null ? "" : raw;
        n = n.substring(n.lastIndexOf('/') + 1).replace('\\', '_');
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < n.length(); ) {
            int cp = n.codePointAt(i);
            boolean printable = !Character.isISOControl(cp) && Character.getType(cp) != Character.FORMAT
                    && Character.getType(cp) != Character.UNASSIGNED && Character.getType(cp) != Character.SURROGATE
                    && Character.getType(cp) != Character.PRIVATE_USE && Character.getType(cp) != Character.LINE_SEPARATOR
                    && Character.getType(cp) != Character.PARAGRAPH_SEPARATOR
                    && (cp == ' ' || !Character.isSpaceChar(cp));
            if (!printable || "<>:\"/\\|?*".indexOf(cp) >= 0) b.append('_');
            else b.appendCodePoint(cp);
            i += Character.charCount(cp);
        }
        n = b.toString().trim();
        if (n.isEmpty()) n = "file.txt";
        int dot = n.lastIndexOf('.');
        int lead = 0;
        while (lead < n.length() && n.charAt(lead) == '.') lead++;
        String stem = n, ext = "";
        if (dot > 0 && dot >= lead) { stem = n.substring(0, dot); ext = n.substring(dot); }
        while ((stem + ext).getBytes(StandardCharsets.UTF_8).length > NAME_MAX_BYTES && !stem.isEmpty()) {
            int cut = stem.offsetByCodePoints(stem.length(), -1);
            stem = stem.substring(0, cut);
        }
        int a = 0, e = stem.length();
        while (a < e && (stem.charAt(a) == ' ' || stem.charAt(a) == '.')) a++;
        while (e > a && (stem.charAt(e - 1) == ' ' || stem.charAt(e - 1) == '.')) e--;
        stem = stem.substring(a, e);
        return (stem.isEmpty() ? "file" : stem) + ext;
    }

    static boolean containsPrivateKey(byte[] d) {
        String t = new String(d, StandardCharsets.ISO_8859_1);
        return t.contains("PRIVATE KEY") || t.contains("PRIVATE-KEY");
    }

    /** A PEM private key WITHOUT its own password: never sent (an FSS3 .fss3key always has one). */
    static boolean unprotectedPrivateKey(byte[] d) {
        String t = new String(d, StandardCharsets.ISO_8859_1);
        return containsPrivateKey(d) && !(t.contains("BEGIN ENCRYPTED PRIVATE KEY") || t.contains("Proc-Type: 4,ENCRYPTED"));
    }

    /** Key files travel as ordinary files, up to 4 KB (text files up to 1 KB), as on the desktop. */
    static final int KEY_FILE_MAX_BYTES = 4096;
    static final String[] SEND_EXTENSIONS = {".txt", ".pem", ".fss3pub", ".fss3key", ".fss3"};
    /** An .fss3 already encrypted with a password travels as it is, in at most 55 packets. */
    static final int FSS3_FILE_MAX_BYTES = 4500;

    static boolean isReadyFss3(String name) {
        return name != null && name.toLowerCase(java.util.Locale.ROOT).endsWith(".fss3");
    }

    /** An .fss3 made with a password by File Secure Suite 3, FSS3 Mobile, QRVaultLink or SonarLink (text or file). */
    static byte[] readyFss3(byte[] d) throws SonarException {
        if (d.length >= 4 && d[0] == 'F' && d[1] == 'S' && d[2] == 'S' && d[3] == '2') {
            throw new SonarException("This file uses the FSS2 format. Open it in File Secure Suite 3 on a computer and "
                    + "encrypt it again.");
        }
        if (d.length < 75 || d[0] != 'F' || d[1] != 'S' || d[2] != 'S' || d[3] != '3') {
            throw new SonarException("This file does not contain FSS3 content.");
        }
        if (d[5] != 1 || (d[7] != Fss3.CONTENT_TEXT && d[7] != Fss3.CONTENT_FILE)) {
            throw new SonarException("This is a key or a message with attached files, or it was encrypted with keys. Open it in "
                    + "File Secure Suite 3.");
        }
        return d;
    }

    static boolean sendable(String name) {
        String n = name == null ? "" : name.toLowerCase(java.util.Locale.ROOT);
        for (String e : SEND_EXTENSIONS) if (n.endsWith(e)) return true;
        return false;
    }

    static int sendLimit(String name) {
        if (isReadyFss3(name)) return FSS3_FILE_MAX_BYTES;
        return name != null && name.toLowerCase(java.util.Locale.ROOT).endsWith(".txt") ? TXT_MAX_BYTES : KEY_FILE_MAX_BYTES;
    }

    static void checkSendFile(String name, byte[] head, long size) throws SonarException {
        if (!sendable(name)) {
            throw new SonarException("Only text files (.txt), key files (.pem, .fss3pub, .fss3key) and .fss3 files encrypted with "
                    + "a password can be sent over sound.");
        }
        if (unprotectedPrivateKey(head)) {
            throw new SonarException("This private key has no password of its own. Protect it with a password in File Secure "
                    + "Suite, then try again.");
        }
        int limit = sendLimit(name);
        if (size > limit) {
            throw new SonarException("This file is " + size + " bytes. The limit for this type is " + limit + " bytes. Send it in "
                    + "another way, for example with QRVaultLink.");
        }
        if (size == 0) throw new SonarException("This file is empty.");
        if (isReadyFss3(name)) readyFss3(head);
    }

    /** Frames of the same length as a real transfer of payloadSize bytes (for time estimates, as on the desktop). */
    static List<String> estimateFrames(int payloadSize) {
        int b64 = 4 * ((payloadSize + 2) / 3);
        int packets = Math.max(1, (b64 + DATA_CHARS - 1) / DATA_CHARS);
        StringBuilder full = new StringBuilder("SL3|D|00|");
        for (int i = 0; i < DATA_CHARS; i++) full.append('A');
        StringBuilder last = new StringBuilder("SL3|D|00|");
        for (int i = 0; i < b64 - DATA_CHARS * (packets - 1); i++) last.append('A');
        StringBuilder head = new StringBuilder("SL3|H|TXT|00|");
        for (int i = 0; i < 64; i++) head.append('0');
        List<String> f = new ArrayList<>();
        f.add(head.toString());
        for (int i = 0; i < packets - 1; i++) f.add(full.toString());
        f.add(last.toString());
        f.add("SL3|E");
        return f;
    }

    static final class TransferEvent {
        static final int HEADER = 1, DATA = 2, DONE = 3, ERROR = 4, IGNORED = 5;
        final int what;
        String type, message;
        int count, received, resumed;
        byte[] payload;
        TransferEvent(int w) { what = w; }
        static TransferEvent error(String m) { TransferEvent e = new TransferEvent(ERROR); e.message = m; return e; }
    }

    /** Rebuilds a transfer; packets of an incomplete transfer are kept (by SHA-256) and merged on a resend. */
    static final class TransferAssembler {
        private static final Pattern NUM = Pattern.compile("[0-9]{1,3}");
        private static final Pattern HEX = Pattern.compile("[0-9a-f]{64}");

        private static final class Partial {
            String type;
            int count;
            Map<Integer, String> parts;
            long time;
        }

        private final Map<String, Partial> partials = new HashMap<>();
        boolean active;
        String type = "", digest = "";
        int count, resumed;
        Map<Integer, String> parts = new HashMap<>();
        long lastFrame;

        void reset() {
            active = false;
            type = digest = "";
            count = resumed = 0;
            parts = new HashMap<>();
            lastFrame = 0;
        }

        int received() { return parts.size(); }

        List<Integer> missing() {
            List<Integer> m = new ArrayList<>();
            for (int i = 0; i < count; i++) if (!parts.containsKey(i)) m.add(i);
            return m;
        }

        private void prune(long now) {
            partials.values().removeIf(p -> now - p.time > PARTIAL_KEEP_MS);
            while (partials.size() > PARTIAL_MAX) {
                String old = null;
                long t = Long.MAX_VALUE;
                for (Map.Entry<String, Partial> e : partials.entrySet()) if (e.getValue().time < t) { t = e.getValue().time; old = e.getKey(); }
                partials.remove(old);
            }
        }

        private void keepPartial(long now) {
            if (active && !parts.isEmpty()) {
                Partial p = new Partial();
                p.type = type;
                p.count = count;
                p.parts = new HashMap<>(parts);
                p.time = now;
                partials.put(digest, p);
                prune(now);
            }
        }

        TransferEvent feed(String text, long now) {
            text = text.trim();
            if (text.startsWith("SL3|H|")) {
                String[] p = text.split("\\|", -1);
                if (p.length == 5 && legacyType(p[2])) {
                    return TransferEvent.error("This was sent by an earlier SonarLink with the FSS2 format or RSA keys. Ask the sender "
                            + "to update SonarLink.");
                }
                if (p.length != 5 || !(TYPE_TEXT_FILE.equals(p[2]) || TYPE_FSS3.equals(p[2]))
                        || !NUM.matcher(p[3]).matches() || !HEX.matcher(p[4]).matches()) {
                    return TransferEvent.error("The header of the transmission is not readable. Ask the sender to send it again.");
                }
                int c = Integer.parseInt(p[3]);
                if (c < 1 || c > frameLimit(p[2])) {
                    return TransferEvent.error("The sender announced " + c + " packets. The limit is " + frameLimit(p[2]) + ".");
                }
                keepPartial(now);
                reset();
                active = true;
                type = p[2];
                count = c;
                digest = p[4];
                prune(now);
                Partial kept = partials.remove(digest);
                if (kept != null && kept.type.equals(type) && kept.count == count) {
                    parts = kept.parts;
                    resumed = parts.size();
                }
                lastFrame = now;
                TransferEvent e = new TransferEvent(TransferEvent.HEADER);
                e.type = type;
                e.count = count;
                e.resumed = resumed;
                return e;
            }
            if (text.startsWith("SL3|D|")) {
                if (!active) return new TransferEvent(TransferEvent.IGNORED);
                String[] p = text.split("\\|", 4);
                if (p.length != 4 || !NUM.matcher(p[2]).matches()) return new TransferEvent(TransferEvent.IGNORED);
                int i = Integer.parseInt(p[2]);
                if (i >= 0 && i < count) parts.put(i, p[3]);
                lastFrame = now;
                TransferEvent e = new TransferEvent(TransferEvent.DATA);
                e.received = received();
                e.count = count;
                return e;
            }
            if ("SL3|E".equals(text)) {
                if (!active) return new TransferEvent(TransferEvent.IGNORED);
                return finish(now);
            }
            return new TransferEvent(TransferEvent.IGNORED);
        }

        TransferEvent finish(long now) {
            List<Integer> miss = missing();
            if (!miss.isEmpty()) {
                StringBuilder n = new StringBuilder();
                for (int i : miss) n.append(n.length() == 0 ? "" : ", ").append(i + 1);
                TransferEvent e = TransferEvent.error("The transfer is incomplete. " + miss.size() + " of " + count
                        + " packets are missing (" + n + "). The packets already received are kept until you stop receiving. Ask "
                        + "the sender to send the same file again.");
                keepPartial(now);
                reset();
                return e;
            }
            byte[] payload;
            try {
                StringBuilder b = new StringBuilder();
                for (int i = 0; i < count; i++) b.append(parts.get(i));
                payload = Base64.getDecoder().decode(b.toString());
            } catch (Exception ex) {
                reset();
                return TransferEvent.error("The received data is damaged. Ask the sender to send it again.");
            }
            String d;
            try {
                d = sha256Hex(payload);
            } catch (Exception ex) {
                d = "";
            }
            if (!d.equals(digest)) {
                reset();
                return TransferEvent.error("The integrity check failed. Ask the sender to send the file again.");
            }
            TransferEvent e = new TransferEvent(TransferEvent.DONE);
            e.type = type;
            e.payload = payload;
            reset();
            return e;
        }

        boolean timedOut(long now) {
            return active && now - lastFrame > RECEIVE_FRAME_TIMEOUT_MS;
        }
    }

    // ------------------------------------------------------------------ helpers

    static String sha256Hex(byte[] d) throws Exception {
        return hex(MessageDigest.getInstance("SHA-256").digest(d));
    }

    static String hex(byte[] b) {
        StringBuilder s = new StringBuilder();
        for (byte x : b) s.append(String.format(java.util.Locale.ROOT, "%02x", x & 0xff));
        return s.toString();
    }

    static byte[] b64(String s) throws SonarException {
        try {
            return Base64.getDecoder().decode(s);
        } catch (Exception e) {
            throw new SonarException("You received a damaged message. Ask the other person to send it again.");
        }
    }
}
