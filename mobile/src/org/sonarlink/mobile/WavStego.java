package org.sonarlink.mobile;

import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.util.Arrays;

/**
 * Reveal (read only) of the message or file that SonarLink desktop hides in a WAV ("SLW1").
 *
 * Same layout as the desktop: the least significant bit of every 16-bit sample (all channels,
 * in file order). The first 336 samples carry the header (magic "SLW1", version, flags, payload
 * length, SHA-256 of the payload); the payload bits are spread over the rest of the audio with a
 * fixed step. The payload is an FSS3 container. The WAV is read as a stream, nothing is kept in
 * memory but the hidden data. No Android imports: testable on a desktop JVM.
 */
final class WavStego {
    private WavStego() { }

    static final int HEADER_BITS = 42 * 8;                     // '>4sBBI32s'
    static final int MAX_SECRET = 2 * 1024 * 1024;             // as the desktop
    static final long MAX_FILE = 400L * 1024 * 1024;           // as the desktop

    static final String NOT_WAV = "This file cannot be used. Choose the original WAV file made by SonarLink, received as a "
            + "document.";
    static final String NOTHING = "No hidden content found. This WAV does not contain any, or it was converted, compressed or "
            + "edited and the hidden content was lost.";
    static final String DAMAGED = "The hidden content is damaged or incomplete.";
    static final String CHANGED = "The integrity check failed. The WAV may have been converted, compressed or edited.";

    static final class StegoException extends Exception {
        StegoException(String m) { super(m); }
    }

    /** Returns the hidden payload (an FSS3 container), checked with its SHA-256. */
    static byte[] reveal(InputStream raw) throws StegoException {
        try {
            return run(new DataInputStream(raw));
        } catch (StegoException e) {
            throw e;
        } catch (EOFException e) {
            throw new StegoException(DAMAGED);
        } catch (IOException e) {
            throw new StegoException("The file could not be read.");
        } catch (OutOfMemoryError e) {
            throw new StegoException("Not enough memory to read this file.");
        }
    }

    private static int le32(DataInputStream in) throws IOException {
        int a = in.readUnsignedByte(), b = in.readUnsignedByte(), c = in.readUnsignedByte(), d = in.readUnsignedByte();
        return a | (b << 8) | (c << 16) | (d << 24);
    }

    private static int le16(DataInputStream in) throws IOException {
        int a = in.readUnsignedByte(), b = in.readUnsignedByte();
        return a | (b << 8);
    }

    private static String tag(DataInputStream in) throws IOException {
        byte[] t = new byte[4];
        in.readFully(t);
        return new String(t, java.nio.charset.StandardCharsets.ISO_8859_1);
    }

    private static void skip(DataInputStream in, long n) throws IOException {
        byte[] buf = new byte[8192];
        while (n > 0) {
            int k = (int) Math.min(n, buf.length);
            in.readFully(buf, 0, k);
            n -= k;
        }
    }

    private static byte[] run(DataInputStream in) throws IOException, StegoException {
        String riff;
        try {
            riff = tag(in);
        } catch (EOFException e) {
            throw new StegoException(NOT_WAV);
        }
        if (!"RIFF".equals(riff)) throw new StegoException(NOT_WAV);
        long riffSize = le32(in) & 0xffffffffL;
        if (riffSize > MAX_FILE) throw new StegoException("This WAV file is too large. The limit is 400 MB.");
        if (!"WAVE".equals(tag(in))) throw new StegoException(NOT_WAV);
        int channels = 0, bits = 0, blockAlign = 0;
        boolean fmt = false;
        while (true) {
            String id = tag(in);
            long size = le32(in) & 0xffffffffL;
            if ("fmt ".equals(id)) {
                if (size < 16) throw new StegoException(NOT_WAV);
                int format = le16(in);
                channels = le16(in);
                le32(in);                       // sample rate
                le32(in);                       // byte rate
                blockAlign = le16(in);
                bits = le16(in);
                skip(in, size - 16 + (size & 1));
                // The desktop writes plain PCM (format 1), 16 bit.
                if (format != 1 || bits != 16 || channels < 1 || blockAlign != 2 * channels) {
                    throw new StegoException(NOT_WAV);
                }
                fmt = true;
            } else if ("data".equals(id)) {
                if (!fmt) throw new StegoException(NOT_WAV);
                // As Python's wave module: whole frames only, every channel's samples in order.
                long total = (size / blockAlign) * channels;
                return readSamples(in, total);
            } else {
                skip(in, size + (size & 1));
            }
        }
    }

    private static byte[] readSamples(DataInputStream in, long total) throws IOException, StegoException {
        if (total < HEADER_BITS + 8) throw new StegoException(NOTHING);
        byte[] header = new byte[HEADER_BITS / 8];
        byte[] buf = new byte[64 * 1024];
        byte[] payload = null, sha = null;
        long c = 0, bitsNeeded = 0, got = 0, step = 0, next = 0;
        while (c < total) {
            int want = (int) Math.min(buf.length / 2, total - c) * 2;
            in.readFully(buf, 0, want);
            for (int i = 0; i < want; i += 2, c++) {
                int bit = buf[i] & 1;                               // low byte first: bit 0 of the sample
                if (c < HEADER_BITS) {
                    if (bit != 0) header[(int) (c >> 3)] |= (byte) (0x80 >>> (c & 7));
                    if (c == HEADER_BITS - 1) {
                        if (header[0] != 'S' || header[1] != 'L' || header[2] != 'W' || header[3] != '1' || header[4] != 1) {
                            throw new StegoException(NOTHING);
                        }
                        long len = ((header[6] & 0xffL) << 24) | ((header[7] & 0xff) << 16)
                                | ((header[8] & 0xff) << 8) | (header[9] & 0xff);
                        bitsNeeded = len * 8;
                        if (len <= 0 || len > MAX_SECRET || bitsNeeded > total - HEADER_BITS) {
                            throw new StegoException(DAMAGED);
                        }
                        payload = new byte[(int) len];
                        sha = Arrays.copyOfRange(header, 10, 42);
                        step = (total - HEADER_BITS) / bitsNeeded;
                        next = HEADER_BITS;
                    }
                } else if (c == next) {
                    if (bit != 0) payload[(int) (got >> 3)] |= (byte) (0x80 >>> (got & 7));
                    got++;
                    if (got == bitsNeeded) return check(payload, sha);
                    next = HEADER_BITS + got * step;
                }
            }
        }
        throw new StegoException(DAMAGED);
    }

    private static byte[] check(byte[] payload, byte[] sha) throws StegoException {
        try {
            if (!MessageDigest.isEqual(MessageDigest.getInstance("SHA-256").digest(payload), sha)) {
                throw new StegoException(CHANGED);
            }
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new StegoException(e.getMessage());
        }
        return payload;
    }
}
