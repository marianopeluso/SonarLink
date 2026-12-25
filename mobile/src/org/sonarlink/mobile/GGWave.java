package org.sonarlink.mobile;

import java.util.ArrayList;
import java.util.List;

/**
 * Pure-Java port of ggwave 0.4.2 (variable-length payloads), so the phone talks to
 * SonarLink desktop (Python ggwave) and to the ggwave Waver app.
 *
 * Ported from ggwave by Georgi Gerganov (MIT, https://github.com/ggerganov/ggwave),
 * including the Reed-Solomon codec by Mike Lubinets (MIT) and the Ooura FFT.
 * Operating parameters are the ggwave defaults: 48 kHz, 1024 samples per frame,
 * float samples in [-1, 1], no resampling, no DSS.
 */
public final class GGWave {

    // ---- constants (ggwave defaults) ------------------------------------------------
    public static final int SAMPLE_RATE = 48000;
    public static final int SAMPLES_PER_FRAME = 1024;
    public static final int MAX_LENGTH_VARIABLE = 140;
    static final int MAX_RECORDED_FRAMES = 2048;
    static final int MAX_SPECTRUM_HISTORY = 4;
    static final int N_BITS_IN_MARKER = 16;
    static final int N_MARKER_FRAMES = 16;
    static final int ENCODED_DATA_OFFSET = 3;
    static final float SOUND_MARKER_THRESHOLD = 3.0f;

    public static final int PROTOCOL_AUDIBLE_NORMAL = 0;
    public static final int PROTOCOL_AUDIBLE_FAST = 1;
    public static final int PROTOCOL_AUDIBLE_FASTEST = 2;

    static final class Protocol {
        final String name; final int freqStart, framesPerTx, bytesPerTx, extra; final boolean enabled;
        Protocol(String name, int freqStart, int framesPerTx, int bytesPerTx, int extra, boolean enabled) {
            this.name = name; this.freqStart = freqStart; this.framesPerTx = framesPerTx;
            this.bytesPerTx = bytesPerTx; this.extra = extra; this.enabled = enabled;
        }
        int nDataBitsPerTx() { return 8 * bytesPerTx; }
    }

    /** ggwave's default protocol table (Normal/Fast/Fastest, ultrasound, DT, MT). */
    static final Protocol[] PROTOCOLS = {
        new Protocol("Normal", 40, 9, 3, 1, true),
        new Protocol("Fast", 40, 6, 3, 1, true),
        new Protocol("Fastest", 40, 3, 3, 1, true),
        new Protocol("[U] Normal", 320, 9, 3, 1, true),
        new Protocol("[U] Fast", 320, 6, 3, 1, true),
        new Protocol("[U] Fastest", 320, 3, 3, 1, true),
        new Protocol("[DT] Normal", 24, 9, 1, 1, true),
        new Protocol("[DT] Fast", 24, 6, 1, 1, true),
        new Protocol("[DT] Fastest", 24, 3, 1, 1, true),
        new Protocol("[MT] Normal", 24, 9, 1, 2, true),
        new Protocol("[MT] Fast", 24, 6, 1, 2, true),
        new Protocol("[MT] Fastest", 24, 3, 1, 2, true),
    };

    static int eccBytesForLength(int len) {
        return len < 4 ? 2 : Math.max(4, 2 * (len / 5));
    }

    // ---- derived parameters ------------------------------------------------------------
    private final int spf = SAMPLES_PER_FRAME;
    private final float isamplesPerFrame = 1.0f / spf;
    private final float hzPerSample = (float) SAMPLE_RATE / spf;
    private final float ihzPerSample = 1.0f / hzPerSample;
    private final int freqDeltaBin = 1;
    private final float freqDeltaHz = 2 * hzPerSample;
    private final int maxDataSize = MAX_LENGTH_VARIABLE + eccBytesForLength(MAX_LENGTH_VARIABLE);

    private double bitFreq(Protocol p, int bit) {
        return (double) (hzPerSample * p.freqStart + freqDeltaHz * bit);
    }

    private static int cRound(double x) {   // C round(): half away from zero
        return (int) (x < 0 ? -Math.floor(-x + 0.5) : Math.floor(x + 0.5));
    }

    // =====================================================================================
    // Encoder
    // =====================================================================================

    /** Waveform (float samples at 48 kHz) for a payload of 1..140 bytes, as ggwave.encode(). */
    public float[] encode(byte[] payload, int protocolId, int volume) {
        if (payload.length == 0 || payload.length > MAX_LENGTH_VARIABLE)
            throw new IllegalArgumentException("payload must be 1-140 bytes");
        if (volume < 0 || volume > 100) throw new IllegalArgumentException("volume 0-100");
        Protocol protocol = PROTOCOLS[protocolId];
        if (protocol.extra != 1) throw new IllegalArgumentException("mono-tone protocols need fixed length");

        final int dataLength = payload.length;
        final float sendVolume = (float) (((double) volume) / 100.0f);
        int[] txData = new int[MAX_LENGTH_VARIABLE + 1];
        txData[0] = dataLength;
        for (int i = 0; i < dataLength; i++) txData[i + 1] = payload[i] & 0xff;

        final int nEcc = eccBytesForLength(dataLength);
        final int sendDataLength = dataLength + ENCODED_DATA_OFFSET;
        final int totalBytes = sendDataLength + nEcc;
        final int totalDataFrames = protocol.extra * ((totalBytes + protocol.bytesPerTx - 1) / protocol.bytesPerTx)
                * protocol.framesPerTx;

        // +3: like ggwave, the last chunk may read up to 2 bytes past the encoded data (zeros)
        int[] dataEncoded = new int[maxDataSize + ENCODED_DATA_OFFSET + 3];
        new ReedSolomon(1, ENCODED_DATA_OFFSET - 1).encode(txData, 0, dataEncoded, 0);
        new ReedSolomon(dataLength, nEcc).encode(txData, 1, dataEncoded, ENCODED_DATA_OFFSET);

        final int maxDataBits = 2 * 16 * 3;   // 2*16*maxBytesPerTx(tx protocols)
        double[] phaseOffsets = new double[maxDataBits];
        for (int k = 0; k < maxDataBits; k++) phaseOffsets[k] = (Math.PI * k) / (protocol.nDataBitsPerTx());
        float[][] bit1 = new float[maxDataBits][spf];
        float[][] bit0 = new float[maxDataBits][spf];
        final double curHzPerSample = hzPerSample;
        final double curIHzPerSample = 1.0 / curHzPerSample;
        for (int k = 0; k < maxDataBits; k++) {
            final double freq = bitFreq(protocol, k);
            final double phaseOffset = phaseOffsets[k];
            for (int i = 0; i < spf; i++) {
                final double curi = i;
                bit1[k][i] = (float) Math.sin((2.0 * Math.PI) * (curi * isamplesPerFrame) * (freq * curIHzPerSample) + phaseOffset);
            }
            for (int i = 0; i < spf; i++) {
                final double curi = i;
                bit0[k][i] = (float) Math.sin((2.0 * Math.PI) * (curi * isamplesPerFrame)
                        * ((freq + hzPerSample * freqDeltaBin) * curIHzPerSample) + phaseOffset);
            }
        }

        final int totalFrames = N_MARKER_FRAMES + totalDataFrames + N_MARKER_FRAMES;
        float[] out = new float[totalFrames * spf];
        float[] output = new float[spf];
        boolean[] dataBits = new boolean[maxDataBits];
        for (int frameId = 0; frameId < totalFrames; frameId++) {
            java.util.Arrays.fill(output, 0f);
            int nFreq = 0;
            if (frameId < N_MARKER_FRAMES) {
                nFreq = N_BITS_IN_MARKER;
                for (int i = 0; i < N_BITS_IN_MARKER; i++) {
                    addAmplitudeSmooth(i % 2 == 0 ? bit1[i] : bit0[i], output, sendVolume, 0, spf, frameId, N_MARKER_FRAMES);
                }
            } else if (frameId < N_MARKER_FRAMES + totalDataFrames) {
                int dataOffset = frameId - N_MARKER_FRAMES;
                int cycleModMain = dataOffset % protocol.framesPerTx;
                dataOffset /= protocol.framesPerTx;
                dataOffset *= protocol.bytesPerTx;
                java.util.Arrays.fill(dataBits, false);
                for (int j = 0; j < protocol.bytesPerTx; j++) {
                    int d = dataEncoded[dataOffset + j] & 15;
                    dataBits[(2 * j) * 16 + d] = true;
                    int d2 = (dataEncoded[dataOffset + j] & 240) >> 4;
                    dataBits[(2 * j + 1) * 16 + d2] = true;
                }
                for (int k = 0; k < 2 * protocol.bytesPerTx * 16; k++) {
                    if (!dataBits[k]) continue;
                    ++nFreq;
                    if (k % 2 != 0) {
                        addAmplitudeSmooth(bit0[k / 2], output, sendVolume, 0, spf, cycleModMain, protocol.framesPerTx);
                    } else {
                        addAmplitudeSmooth(bit1[k / 2], output, sendVolume, 0, spf, cycleModMain, protocol.framesPerTx);
                    }
                }
            } else {
                nFreq = N_BITS_IN_MARKER;
                final int fId = frameId - (N_MARKER_FRAMES + totalDataFrames);
                for (int i = 0; i < N_BITS_IN_MARKER; i++) {
                    addAmplitudeSmooth(i % 2 == 0 ? bit0[i] : bit1[i], output, sendVolume, 0, spf, fId, N_MARKER_FRAMES);
                }
            }
            if (nFreq == 0) nFreq = 1;
            final float scale = 1.0f / nFreq;
            for (int i = 0; i < spf; i++) out[frameId * spf + i] = output[i] * scale;
        }
        return out;
    }

    private static void addAmplitudeSmooth(float[] src, float[] dst, float scalar, int startId, int finalId,
                                           int cycleMod, int nPerCycle) {
        final int nTotal = nPerCycle * finalId;
        final float frac = 0.15f;
        final float ds = frac * nTotal;
        final float ids = 1.0f / ds;
        final int nBegin = (int) (frac * nTotal);
        final int nEnd = (int) ((1.0f - frac) * nTotal);
        for (int i = startId; i < finalId; i++) {
            final float k = cycleMod * finalId + i;
            if (k < nBegin) {
                dst[i] += scalar * src[i] * (k * ids);
            } else if (k > nEnd) {
                dst[i] += scalar * src[i] * (((float) (nTotal) - k) * ids);
            } else {
                dst[i] += scalar * src[i];
            }
        }
    }

    // =====================================================================================
    // Decoder (streaming)
    // =====================================================================================

    private final float[] amplitude = new float[spf];
    private final float[][] amplitudeHistory = new float[MAX_SPECTRUM_HISTORY][spf];
    private final float[] amplitudeAverage = new float[spf];
    private final float[] amplitudeRecorded = new float[MAX_RECORDED_FRAMES * spf];
    private final float[] fftOut = new float[2 * spf];
    private final float[] spectrum = new float[spf];
    private final int[] fftWorkI = new int[3 + (int) Math.sqrt(spf / 2)];
    private final float[] fftWorkF = new float[spf / 2];
    private final int[] rxDataEncoded = new int[maxDataSize + ENCODED_DATA_OFFSET];
    private final int[] rxData = new int[MAX_LENGTH_VARIABLE + 1];
    private int samplesNeeded = spf;
    private int historyId = 0;
    private boolean receiving = false, analyzing = false;
    private int nMarkersSuccess = 0, markerFreqStart = 0, recvDurationFrames = 0;
    private int framesToRecord = 0, framesLeftToRecord = 0;
    private final List<byte[]> decoded = new ArrayList<>();

    /** True while a transmission is being recorded (start marker heard). */
    public boolean isReceiving() { return receiving; }

    /**
     * Feed captured samples (float, 48 kHz, any count). Returns the payloads decoded while
     * processing them (usually none, sometimes one).
     */
    public List<byte[]> decode(float[] samples, int offset, int count) {
        decoded.clear();
        int pos = offset;
        int remaining = count;
        while (remaining > 0) {
            int n = Math.min(remaining, samplesNeeded);
            int start = spf - samplesNeeded;
            System.arraycopy(samples, pos, amplitude, start, n);
            pos += n;
            remaining -= n;
            if (n == samplesNeeded) {
                decodeVariable();
                samplesNeeded = spf;
            } else {
                samplesNeeded -= n;
            }
        }
        return new ArrayList<>(decoded);
    }

    private void computeSpectrumFromFftOut() {
        for (int i = 0; i < spf; i++) {
            spectrum[i] = fftOut[2 * i] * fftOut[2 * i] + fftOut[2 * i + 1] * fftOut[2 * i + 1];
        }
        for (int i = 1; i < spf / 2; i++) spectrum[i] += spectrum[spf - i];
    }

    private void decodeVariable() {
        System.arraycopy(amplitude, 0, amplitudeHistory[historyId], 0, spf);
        if (++historyId >= MAX_SPECTRUM_HISTORY) historyId = 0;

        if (historyId == 0 || receiving) {
            java.util.Arrays.fill(amplitudeAverage, 0f);
            for (int j = 0; j < MAX_SPECTRUM_HISTORY; j++) {
                float[] s = amplitudeHistory[j];
                for (int i = 0; i < spf; i++) amplitudeAverage[i] += s[i];
            }
            final float norm = 1.0f / MAX_SPECTRUM_HISTORY;
            for (int i = 0; i < spf; i++) amplitudeAverage[i] *= norm;
            System.arraycopy(amplitudeAverage, 0, fftOut, 0, spf);
            Fft.rdft(spf, fftOut, fftWorkI, fftWorkF);
            computeSpectrumFromFftOut();
        }

        if (framesLeftToRecord > 0) {
            System.arraycopy(amplitude, 0, amplitudeRecorded, (framesToRecord - framesLeftToRecord) * spf, spf);
            if (--framesLeftToRecord <= 0) analyzing = true;
        }

        if (analyzing) analyze();

        if (!receiving) {
            boolean isReceiving = false;
            for (Protocol protocol : PROTOCOLS) {
                if (!protocol.enabled) continue;
                int nDetected = N_BITS_IN_MARKER;
                for (int i = 0; i < N_BITS_IN_MARKER; i++) {
                    int bin = cRound(bitFreq(protocol, i) * ihzPerSample);
                    if (i % 2 == 0) {
                        if (spectrum[bin] <= SOUND_MARKER_THRESHOLD * spectrum[bin + freqDeltaBin]) --nDetected;
                    } else {
                        if (spectrum[bin] >= SOUND_MARKER_THRESHOLD * spectrum[bin + freqDeltaBin]) --nDetected;
                    }
                }
                if (nDetected == N_BITS_IN_MARKER) {
                    markerFreqStart = protocol.freqStart;
                    isReceiving = true;
                    break;
                }
            }
            if (isReceiving) {
                ++nMarkersSuccess;
            } else {
                nMarkersSuccess = 0;
            }
            if (isReceiving) {
                receiving = true;
                java.util.Arrays.fill(rxData, 0);
                // max receive duration: maxFramesPerTx(excluding MT) = 9, minBytesPerTx = 1
                recvDurationFrames = 2 * N_MARKER_FRAMES + 9 * ((MAX_LENGTH_VARIABLE
                        + eccBytesForLength(MAX_LENGTH_VARIABLE)) / 1 + 1);
                nMarkersSuccess = 0;
                framesToRecord = recvDurationFrames;
                framesLeftToRecord = recvDurationFrames;
            }
        } else {
            boolean isEnded = false;
            for (Protocol protocol : PROTOCOLS) {
                if (!protocol.enabled) continue;
                int nDetected = N_BITS_IN_MARKER;
                for (int i = 0; i < N_BITS_IN_MARKER; i++) {
                    int bin = cRound(bitFreq(protocol, i) * ihzPerSample);
                    if (i % 2 == 0) {
                        if (spectrum[bin] >= SOUND_MARKER_THRESHOLD * spectrum[bin + freqDeltaBin]) nDetected--;
                    } else {
                        if (spectrum[bin] <= SOUND_MARKER_THRESHOLD * spectrum[bin + freqDeltaBin]) nDetected--;
                    }
                }
                if (nDetected == N_BITS_IN_MARKER) { isEnded = true; break; }
            }
            if (isEnded) {
                ++nMarkersSuccess;
            } else {
                nMarkersSuccess = 0;
            }
            if (isEnded && framesToRecord > 1) {
                recvDurationFrames -= framesLeftToRecord - 1;
                nMarkersSuccess = 0;
                framesLeftToRecord = 1;
            }
        }
    }

    private void analyze() {
        final int stepsPerFrame = 16;
        final int step = spf / stepsPerFrame;
        boolean isValid = false;
        int dataLength = -1;

        for (int protocolId = 0; protocolId < PROTOCOLS.length; protocolId++) {
            final Protocol protocol = PROTOCOLS[protocolId];
            if (!protocol.enabled || protocol.extra == 2 || protocol.freqStart != markerFreqStart) continue;
            java.util.Arrays.fill(spectrum, 0f);

            for (int ii = N_MARKER_FRAMES * stepsPerFrame - 1; ii >= 0; --ii) {
                boolean knownLength = false;
                int decodedLength = 0;
                final int offsetStart = ii;
                for (int itx = 0; itx < 1024; ++itx) {
                    int offsetTx = offsetStart + itx * protocol.framesPerTx * stepsPerFrame;
                    if (offsetTx >= recvDurationFrames * stepsPerFrame
                            || (itx + 1) * protocol.bytesPerTx >= rxDataEncoded.length) break;

                    System.arraycopy(amplitudeRecorded, offsetTx * step, fftOut, 0, spf);
                    for (int k = 1; k < protocol.framesPerTx; ++k) {
                        int base = (offsetTx + k * stepsPerFrame) * step;
                        for (int i = 0; i < spf; ++i) fftOut[i] += amplitudeRecorded[base + i];
                    }
                    Fft.rdft(spf, fftOut, fftWorkI, fftWorkF);
                    computeSpectrumFromFftOut();

                    int curByte = 0;
                    for (int i = 0; i < 2 * protocol.bytesPerTx; ++i) {
                        double freq = hzPerSample * protocol.freqStart;
                        int bin = cRound(freq * ihzPerSample) + 16 * i;
                        int kmax = 0;
                        double amax = 0.0;
                        for (int k = 0; k < 16; ++k) {
                            if (spectrum[bin + k] > amax) { kmax = k; amax = spectrum[bin + k]; }
                        }
                        if (i % 2 != 0) {
                            curByte = (curByte + (kmax << 4)) & 0xff;
                            rxDataEncoded[itx * protocol.bytesPerTx + i / 2] = curByte;
                            curByte = 0;
                        } else {
                            curByte = kmax;
                        }
                    }

                    if (itx * protocol.bytesPerTx > ENCODED_DATA_OFFSET && !knownLength) {
                        if (new ReedSolomon(1, ENCODED_DATA_OFFSET - 1).decode(rxDataEncoded, 0, rxData) == 0
                                && rxData[0] > 0 && rxData[0] <= 140) {
                            knownLength = true;
                            decodedLength = rxData[0];
                            final int nTotalBytesExpected = ENCODED_DATA_OFFSET + decodedLength + eccBytesForLength(decodedLength);
                            final int nTotalFramesExpected = 2 * N_MARKER_FRAMES
                                    + ((nTotalBytesExpected + protocol.bytesPerTx - 1) / protocol.bytesPerTx) * protocol.framesPerTx;
                            if (recvDurationFrames > nTotalFramesExpected
                                    || recvDurationFrames < nTotalFramesExpected - 2 * N_MARKER_FRAMES) {
                                knownLength = false;
                                break;
                            }
                        } else {
                            break;
                        }
                    }
                    {
                        final int nTotalBytesExpected = ENCODED_DATA_OFFSET + decodedLength + eccBytesForLength(decodedLength);
                        if (knownLength && itx * protocol.bytesPerTx > nTotalBytesExpected + 1) break;
                    }
                }

                if (knownLength) {
                    int[] out = new int[decodedLength];
                    if (new ReedSolomon(decodedLength, eccBytesForLength(decodedLength))
                            .decode(rxDataEncoded, ENCODED_DATA_OFFSET, out) == 0) {
                        if (decodedLength > 0) {
                            System.arraycopy(out, 0, rxData, 0, decodedLength);
                            isValid = true;
                            dataLength = decodedLength;
                        }
                    }
                }
                if (isValid) break;
            }
            if (isValid) break;
        }

        framesToRecord = 0;
        if (isValid) {
            byte[] payload = new byte[dataLength];
            for (int i = 0; i < dataLength; i++) payload[i] = (byte) rxData[i];
            decoded.add(payload);
        } else {
            framesToRecord = -1;
        }
        receiving = false;
        analyzing = false;
        java.util.Arrays.fill(spectrum, 0f);
    }

    // =====================================================================================
    // Ooura real FFT (forward only), as used by ggwave
    // =====================================================================================
    static final class Fft {
        static void rdft(int n, float[] a, int[] ip, float[] w) {
            int nw = ip[0];
            if (n > (nw << 2)) { nw = n >> 2; makewt(nw, ip, w); }
            int nc = ip[1];
            if (n > (nc << 2)) { nc = n >> 2; makect(nc, ip, w, nw); }
            if (n > 4) {
                bitrv2(n, ip, 2, a);
                cftfsub(n, a, w);
                rftfsub(n, a, nc, w, nw);
            } else if (n == 4) {
                cftfsub(n, a, w);
            }
            float xi = a[0] - a[1];
            a[0] += a[1];
            a[1] = xi;
        }

        static void makewt(int nw, int[] ip, float[] w) {
            ip[0] = nw;
            ip[1] = 1;
            if (nw > 2) {
                int nwh = nw >> 1;
                float delta = (float) (Math.atan(1.0) / nwh);
                w[0] = 1;
                w[1] = 0;
                w[nwh] = (float) Math.cos(delta * nwh);
                w[nwh + 1] = w[nwh];
                if (nwh > 2) {
                    for (int j = 2; j < nwh; j += 2) {
                        float x = (float) Math.cos(delta * j);
                        float y = (float) Math.sin(delta * j);
                        w[j] = x;
                        w[j + 1] = y;
                        w[nw - j] = y;
                        w[nw - j + 1] = x;
                    }
                    bitrv2(nw, ip, 2, w);
                }
            }
        }

        static void makect(int nc, int[] ip, float[] w, int off) {
            ip[1] = nc;
            if (nc > 1) {
                int nch = nc >> 1;
                float delta = (float) (Math.atan(1.0) / nch);
                w[off] = (float) Math.cos(delta * nch);
                w[off + nch] = (float) (0.5 * w[off]);
                for (int j = 1; j < nch; j++) {
                    w[off + j] = (float) (0.5 * Math.cos(delta * j));
                    w[off + nc - j] = (float) (0.5 * Math.sin(delta * j));
                }
            }
        }

        static void bitrv2(int n, int[] ipa, int ipo, float[] a) {
            int j, j1, k, k1, l, m, m2;
            float xr, xi, yr, yi;
            ipa[ipo] = 0;
            l = n;
            m = 1;
            while ((m << 3) < l) {
                l >>= 1;
                for (j = 0; j < m; j++) ipa[ipo + m + j] = ipa[ipo + j] + l;
                m <<= 1;
            }
            m2 = 2 * m;
            if ((m << 3) == l) {
                for (k = 0; k < m; k++) {
                    for (j = 0; j < k; j++) {
                        j1 = 2 * j + ipa[ipo + k];
                        k1 = 2 * k + ipa[ipo + j];
                        xr = a[j1]; xi = a[j1 + 1]; yr = a[k1]; yi = a[k1 + 1];
                        a[j1] = yr; a[j1 + 1] = yi; a[k1] = xr; a[k1 + 1] = xi;
                        j1 += m2; k1 += 2 * m2;
                        xr = a[j1]; xi = a[j1 + 1]; yr = a[k1]; yi = a[k1 + 1];
                        a[j1] = yr; a[j1 + 1] = yi; a[k1] = xr; a[k1 + 1] = xi;
                        j1 += m2; k1 -= m2;
                        xr = a[j1]; xi = a[j1 + 1]; yr = a[k1]; yi = a[k1 + 1];
                        a[j1] = yr; a[j1 + 1] = yi; a[k1] = xr; a[k1 + 1] = xi;
                        j1 += m2; k1 += 2 * m2;
                        xr = a[j1]; xi = a[j1 + 1]; yr = a[k1]; yi = a[k1 + 1];
                        a[j1] = yr; a[j1 + 1] = yi; a[k1] = xr; a[k1 + 1] = xi;
                    }
                    j1 = 2 * k + m2 + ipa[ipo + k];
                    k1 = j1 + m2;
                    xr = a[j1]; xi = a[j1 + 1]; yr = a[k1]; yi = a[k1 + 1];
                    a[j1] = yr; a[j1 + 1] = yi; a[k1] = xr; a[k1 + 1] = xi;
                }
            } else {
                for (k = 1; k < m; k++) {
                    for (j = 0; j < k; j++) {
                        j1 = 2 * j + ipa[ipo + k];
                        k1 = 2 * k + ipa[ipo + j];
                        xr = a[j1]; xi = a[j1 + 1]; yr = a[k1]; yi = a[k1 + 1];
                        a[j1] = yr; a[j1 + 1] = yi; a[k1] = xr; a[k1 + 1] = xi;
                        j1 += m2; k1 += m2;
                        xr = a[j1]; xi = a[j1 + 1]; yr = a[k1]; yi = a[k1 + 1];
                        a[j1] = yr; a[j1 + 1] = yi; a[k1] = xr; a[k1 + 1] = xi;
                    }
                }
            }
        }

        static void cftfsub(int n, float[] a, float[] w) {
            int j, j1, j2, j3, l;
            float x0r, x0i, x1r, x1i, x2r, x2i, x3r, x3i;
            l = 2;
            if (n > 8) {
                cft1st(n, a, w);
                l = 8;
                while ((l << 2) < n) { cftmdl(n, l, a, w); l <<= 2; }
            }
            if ((l << 2) == n) {
                for (j = 0; j < l; j += 2) {
                    j1 = j + l; j2 = j1 + l; j3 = j2 + l;
                    x0r = a[j] + a[j1]; x0i = a[j + 1] + a[j1 + 1];
                    x1r = a[j] - a[j1]; x1i = a[j + 1] - a[j1 + 1];
                    x2r = a[j2] + a[j3]; x2i = a[j2 + 1] + a[j3 + 1];
                    x3r = a[j2] - a[j3]; x3i = a[j2 + 1] - a[j3 + 1];
                    a[j] = x0r + x2r; a[j + 1] = x0i + x2i;
                    a[j2] = x0r - x2r; a[j2 + 1] = x0i - x2i;
                    a[j1] = x1r - x3i; a[j1 + 1] = x1i + x3r;
                    a[j3] = x1r + x3i; a[j3 + 1] = x1i - x3r;
                }
            } else {
                for (j = 0; j < l; j += 2) {
                    j1 = j + l;
                    x0r = a[j] - a[j1]; x0i = a[j + 1] - a[j1 + 1];
                    a[j] += a[j1]; a[j + 1] += a[j1 + 1];
                    a[j1] = x0r; a[j1 + 1] = x0i;
                }
            }
        }

        static void cft1st(int n, float[] a, float[] w) {
            int j, k1, k2;
            float wk1r, wk1i, wk2r, wk2i, wk3r, wk3i;
            float x0r, x0i, x1r, x1i, x2r, x2i, x3r, x3i;
            x0r = a[0] + a[2]; x0i = a[1] + a[3];
            x1r = a[0] - a[2]; x1i = a[1] - a[3];
            x2r = a[4] + a[6]; x2i = a[5] + a[7];
            x3r = a[4] - a[6]; x3i = a[5] - a[7];
            a[0] = x0r + x2r; a[1] = x0i + x2i;
            a[4] = x0r - x2r; a[5] = x0i - x2i;
            a[2] = x1r - x3i; a[3] = x1i + x3r;
            a[6] = x1r + x3i; a[7] = x1i - x3r;
            wk1r = w[2];
            x0r = a[8] + a[10]; x0i = a[9] + a[11];
            x1r = a[8] - a[10]; x1i = a[9] - a[11];
            x2r = a[12] + a[14]; x2i = a[13] + a[15];
            x3r = a[12] - a[14]; x3i = a[13] - a[15];
            a[8] = x0r + x2r; a[9] = x0i + x2i;
            a[12] = x2i - x0i; a[13] = x0r - x2r;
            x0r = x1r - x3i; x0i = x1i + x3r;
            a[10] = wk1r * (x0r - x0i); a[11] = wk1r * (x0r + x0i);
            x0r = x3i + x1r; x0i = x3r - x1i;
            a[14] = wk1r * (x0i - x0r); a[15] = wk1r * (x0i + x0r);
            k1 = 0;
            for (j = 16; j < n; j += 16) {
                k1 += 2; k2 = 2 * k1;
                wk2r = w[k1]; wk2i = w[k1 + 1];
                wk1r = w[k2]; wk1i = w[k2 + 1];
                wk3r = wk1r - 2 * wk2i * wk1i;
                wk3i = 2 * wk2i * wk1r - wk1i;
                x0r = a[j] + a[j + 2]; x0i = a[j + 1] + a[j + 3];
                x1r = a[j] - a[j + 2]; x1i = a[j + 1] - a[j + 3];
                x2r = a[j + 4] + a[j + 6]; x2i = a[j + 5] + a[j + 7];
                x3r = a[j + 4] - a[j + 6]; x3i = a[j + 5] - a[j + 7];
                a[j] = x0r + x2r; a[j + 1] = x0i + x2i;
                x0r -= x2r; x0i -= x2i;
                a[j + 4] = wk2r * x0r - wk2i * x0i; a[j + 5] = wk2r * x0i + wk2i * x0r;
                x0r = x1r - x3i; x0i = x1i + x3r;
                a[j + 2] = wk1r * x0r - wk1i * x0i; a[j + 3] = wk1r * x0i + wk1i * x0r;
                x0r = x1r + x3i; x0i = x1i - x3r;
                a[j + 6] = wk3r * x0r - wk3i * x0i; a[j + 7] = wk3r * x0i + wk3i * x0r;
                wk1r = w[k2 + 2]; wk1i = w[k2 + 3];
                wk3r = wk1r - 2 * wk2r * wk1i;
                wk3i = 2 * wk2r * wk1r - wk1i;
                x0r = a[j + 8] + a[j + 10]; x0i = a[j + 9] + a[j + 11];
                x1r = a[j + 8] - a[j + 10]; x1i = a[j + 9] - a[j + 11];
                x2r = a[j + 12] + a[j + 14]; x2i = a[j + 13] + a[j + 15];
                x3r = a[j + 12] - a[j + 14]; x3i = a[j + 13] - a[j + 15];
                a[j + 8] = x0r + x2r; a[j + 9] = x0i + x2i;
                x0r -= x2r; x0i -= x2i;
                a[j + 12] = -wk2i * x0r - wk2r * x0i; a[j + 13] = -wk2i * x0i + wk2r * x0r;
                x0r = x1r - x3i; x0i = x1i + x3r;
                a[j + 10] = wk1r * x0r - wk1i * x0i; a[j + 11] = wk1r * x0i + wk1i * x0r;
                x0r = x1r + x3i; x0i = x1i - x3r;
                a[j + 14] = wk3r * x0r - wk3i * x0i; a[j + 15] = wk3r * x0i + wk3i * x0r;
            }
        }

        static void cftmdl(int n, int l, float[] a, float[] w) {
            int j, j1, j2, j3, k, k1, k2, m, m2;
            float wk1r, wk1i, wk2r, wk2i, wk3r, wk3i;
            float x0r, x0i, x1r, x1i, x2r, x2i, x3r, x3i;
            m = l << 2;
            for (j = 0; j < l; j += 2) {
                j1 = j + l; j2 = j1 + l; j3 = j2 + l;
                x0r = a[j] + a[j1]; x0i = a[j + 1] + a[j1 + 1];
                x1r = a[j] - a[j1]; x1i = a[j + 1] - a[j1 + 1];
                x2r = a[j2] + a[j3]; x2i = a[j2 + 1] + a[j3 + 1];
                x3r = a[j2] - a[j3]; x3i = a[j2 + 1] - a[j3 + 1];
                a[j] = x0r + x2r; a[j + 1] = x0i + x2i;
                a[j2] = x0r - x2r; a[j2 + 1] = x0i - x2i;
                a[j1] = x1r - x3i; a[j1 + 1] = x1i + x3r;
                a[j3] = x1r + x3i; a[j3 + 1] = x1i - x3r;
            }
            wk1r = w[2];
            for (j = m; j < l + m; j += 2) {
                j1 = j + l; j2 = j1 + l; j3 = j2 + l;
                x0r = a[j] + a[j1]; x0i = a[j + 1] + a[j1 + 1];
                x1r = a[j] - a[j1]; x1i = a[j + 1] - a[j1 + 1];
                x2r = a[j2] + a[j3]; x2i = a[j2 + 1] + a[j3 + 1];
                x3r = a[j2] - a[j3]; x3i = a[j2 + 1] - a[j3 + 1];
                a[j] = x0r + x2r; a[j + 1] = x0i + x2i;
                a[j2] = x2i - x0i; a[j2 + 1] = x0r - x2r;
                x0r = x1r - x3i; x0i = x1i + x3r;
                a[j1] = wk1r * (x0r - x0i); a[j1 + 1] = wk1r * (x0r + x0i);
                x0r = x3i + x1r; x0i = x3r - x1i;
                a[j3] = wk1r * (x0i - x0r); a[j3 + 1] = wk1r * (x0i + x0r);
            }
            k1 = 0;
            m2 = 2 * m;
            for (k = m2; k < n; k += m2) {
                k1 += 2; k2 = 2 * k1;
                wk2r = w[k1]; wk2i = w[k1 + 1];
                wk1r = w[k2]; wk1i = w[k2 + 1];
                wk3r = wk1r - 2 * wk2i * wk1i;
                wk3i = 2 * wk2i * wk1r - wk1i;
                for (j = k; j < l + k; j += 2) {
                    j1 = j + l; j2 = j1 + l; j3 = j2 + l;
                    x0r = a[j] + a[j1]; x0i = a[j + 1] + a[j1 + 1];
                    x1r = a[j] - a[j1]; x1i = a[j + 1] - a[j1 + 1];
                    x2r = a[j2] + a[j3]; x2i = a[j2 + 1] + a[j3 + 1];
                    x3r = a[j2] - a[j3]; x3i = a[j2 + 1] - a[j3 + 1];
                    a[j] = x0r + x2r; a[j + 1] = x0i + x2i;
                    x0r -= x2r; x0i -= x2i;
                    a[j2] = wk2r * x0r - wk2i * x0i; a[j2 + 1] = wk2r * x0i + wk2i * x0r;
                    x0r = x1r - x3i; x0i = x1i + x3r;
                    a[j1] = wk1r * x0r - wk1i * x0i; a[j1 + 1] = wk1r * x0i + wk1i * x0r;
                    x0r = x1r + x3i; x0i = x1i - x3r;
                    a[j3] = wk3r * x0r - wk3i * x0i; a[j3 + 1] = wk3r * x0i + wk3i * x0r;
                }
                wk1r = w[k2 + 2]; wk1i = w[k2 + 3];
                wk3r = wk1r - 2 * wk2r * wk1i;
                wk3i = 2 * wk2r * wk1r - wk1i;
                for (j = k + m; j < l + (k + m); j += 2) {
                    j1 = j + l; j2 = j1 + l; j3 = j2 + l;
                    x0r = a[j] + a[j1]; x0i = a[j + 1] + a[j1 + 1];
                    x1r = a[j] - a[j1]; x1i = a[j + 1] - a[j1 + 1];
                    x2r = a[j2] + a[j3]; x2i = a[j2 + 1] + a[j3 + 1];
                    x3r = a[j2] - a[j3]; x3i = a[j2 + 1] - a[j3 + 1];
                    a[j] = x0r + x2r; a[j + 1] = x0i + x2i;
                    x0r -= x2r; x0i -= x2i;
                    a[j2] = -wk2i * x0r - wk2r * x0i; a[j2 + 1] = -wk2i * x0i + wk2r * x0r;
                    x0r = x1r - x3i; x0i = x1i + x3r;
                    a[j1] = wk1r * x0r - wk1i * x0i; a[j1 + 1] = wk1r * x0i + wk1i * x0r;
                    x0r = x1r + x3i; x0i = x1i - x3r;
                    a[j3] = wk3r * x0r - wk3i * x0i; a[j3 + 1] = wk3r * x0i + wk3i * x0r;
                }
            }
        }

        static void rftfsub(int n, float[] a, int nc, float[] c, int off) {
            int m = n >> 1;
            int ks = 2 * nc / m;
            int kk = 0;
            for (int j = 2; j < m; j += 2) {
                int k = n - j;
                kk += ks;
                float wkr = (float) (0.5 - c[off + nc - kk]);
                float wki = c[off + kk];
                float xr = a[j] - a[k];
                float xi = a[j + 1] + a[k + 1];
                float yr = wkr * xr - wki * xi;
                float yi = wkr * xi + wki * xr;
                a[j] -= yr;
                a[j + 1] -= yi;
                a[k] += yr;
                a[k + 1] -= yi;
            }
        }
    }

    // =====================================================================================
    // Reed-Solomon over GF(256), polynomial 0x11d (port of RS by Mike Lubinets, MIT)
    // =====================================================================================
    static final class ReedSolomon {
        static final int[] EXP = new int[512];
        static final int[] LOG = new int[256];
        static {
            int x = 1;
            for (int i = 0; i < 255; i++) {
                EXP[i] = x;
                LOG[x] = i;
                x <<= 1;
                if ((x & 0x100) != 0) x ^= 0x11d;
            }
            for (int i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
            LOG[0] = 0;
        }

        static int mul(int x, int y) {
            if (x == 0 || y == 0) return 0;
            return EXP[LOG[x] + LOG[y]];
        }
        static int div(int x, int y) {
            if (x == 0) return 0;
            return EXP[(LOG[x] + 255 - LOG[y]) % 255];
        }
        static int pow(int x, int power) {
            long i = LOG[x];
            i *= power;
            i %= 255;
            if (i < 0) i += 255;
            return EXP[(int) i];
        }
        static int inverse(int x) { return EXP[255 - LOG[x]]; }

        /** A polynomial: coefficients + current length (as RS::Poly). */
        static final class Poly {
            final int[] c; int length;
            Poly(int size) { c = new int[size]; }
            void set(int[] src, int srcOff, int len, int offset) {
                System.arraycopy(src, srcOff, c, offset, len);
                length = len + offset;
            }
            void copyFrom(Poly src) {
                length = Math.max(length, src.length);
                System.arraycopy(src.c, 0, c, 0, length);
            }
            void append(int v) { c[length++] = v & 0xff; }
            void reset() { java.util.Arrays.fill(c, 0); }
        }

        final int msgLength, eccLength;
        final Poly msgIn, msgOut, generator, tpoly1, tpoly2, msgE, tpoly3, tpoly4, syndromes, forney,
                erasuresLoc, errorsLoc, erasures, errors, coefPos, errEval;

        ReedSolomon(int msgLength, int eccLength) {
            this.msgLength = msgLength;
            this.eccLength = eccLength;
            int encLen = msgLength + eccLength, polyLen = eccLength * 2;
            msgIn = new Poly(encLen); msgOut = new Poly(encLen);
            generator = new Poly(polyLen); tpoly1 = new Poly(polyLen); tpoly2 = new Poly(polyLen);
            msgE = new Poly(encLen);
            tpoly3 = new Poly(polyLen); tpoly4 = new Poly(polyLen); syndromes = new Poly(polyLen);
            forney = new Poly(polyLen); erasuresLoc = new Poly(polyLen); errorsLoc = new Poly(polyLen);
            erasures = new Poly(polyLen); errors = new Poly(polyLen); coefPos = new Poly(polyLen);
            errEval = new Poly(polyLen);
        }

        // ---- polynomial helpers (gf::poly_*) ----
        static void polyScale(Poly p, Poly newp, int x) {
            newp.length = p.length;
            for (int i = 0; i < p.length; i++) newp.c[i] = mul(p.c[i], x);
        }
        static void polyAdd(Poly p, Poly q, Poly newp) {
            newp.length = Math.max(p.length, q.length);
            java.util.Arrays.fill(newp.c, 0, newp.length, 0);
            for (int i = 0; i < p.length; i++) newp.c[i + newp.length - p.length] = p.c[i];
            for (int i = 0; i < q.length; i++) newp.c[i + newp.length - q.length] ^= q.c[i];
        }
        static void polyMul(Poly p, Poly q, Poly newp) {
            newp.length = p.length + q.length - 1;
            java.util.Arrays.fill(newp.c, 0, newp.length, 0);
            for (int j = 0; j < q.length; j++)
                for (int i = 0; i < p.length; i++) newp.c[i + j] ^= mul(p.c[i], q.c[j]);
        }
        static void polyDiv(Poly p, Poly q, Poly newp) {
            if (p != newp) System.arraycopy(p.c, 0, newp.c, 0, p.length);
            newp.length = p.length;
            for (int i = 0; i < (p.length - (q.length - 1)); i++) {
                int coef = newp.c[i];
                if (coef != 0) {
                    for (int j = 1; j < q.length; j++) {
                        if (q.c[j] != 0) newp.c[i + j] ^= mul(q.c[j], coef);
                    }
                }
            }
            int sep = p.length - (q.length - 1);
            System.arraycopy(newp.c, sep, newp.c, 0, newp.length - sep);
            newp.length = newp.length - sep;
        }
        static int polyEval(Poly p, int x) {
            int y = p.c[0];
            for (int i = 1; i < p.length; i++) y = mul(y, x) ^ p.c[i];
            return y & 0xff;
        }

        void generatorPoly() {
            Poly gen = generator;
            gen.c[0] = 1;
            gen.length = 1;
            Poly mulp = tpoly1, temp = tpoly2;
            mulp.length = 2;
            for (int i = 0; i < eccLength; i++) {
                mulp.c[0] = 1;
                mulp.c[1] = pow(2, i);
                polyMul(gen, mulp, temp);
                gen.copyFrom(temp);
            }
        }

        /** dst[dOff..] = src message followed by its ECC bytes. */
        void encode(int[] src, int sOff, int[] dst, int dOff) {
            System.arraycopy(src, sOff, dst, dOff, msgLength);
            msgIn.reset(); msgOut.reset();
            generatorPoly();
            Poly gen = generator;
            msgIn.set(src, sOff, msgLength, 0);
            msgOut.set(src, sOff, msgLength, 0);
            msgOut.length = msgIn.length + eccLength;
            for (int i = 0; i < msgLength; i++) {
                int coef = msgOut.c[i];
                if (coef != 0) {
                    for (int j = 1; j < gen.length; j++) msgOut.c[i + j] ^= mul(gen.c[j], coef);
                }
            }
            System.arraycopy(msgOut.c, msgLength, dst, dOff + msgLength, eccLength);
        }

        /** Decode msg+ecc starting at src[sOff]; corrected message into dst[0..msgLength). 0 = ok. */
        int decode(int[] src, int sOff, int[] dst) {
            final int srcLen = msgLength + eccLength;
            msgIn.set(src, sOff, msgLength, 0);
            msgIn.set(src, sOff + msgLength, eccLength, msgLength);
            msgOut.copyFrom(msgIn);
            erasures.length = 0;
            if (erasures.length > eccLength) return 1;

            calcSyndromes(msgIn);
            boolean hasErrors = false;
            for (int i = 0; i < syndromes.length; i++) {
                if (syndromes.c[i] != 0) { hasErrors = true; break; }
            }
            if (hasErrors) {
                calcForneySyndromes(syndromes, erasures, srcLen);
                if (!findErrorLocator(forney, 0)) {
                    // C++ ignores the result here and continues with the last locator
                }
                Poly eloc = errorsLoc, reloc = tpoly1;
                reloc.length = eloc.length;
                for (int i = eloc.length - 1, j = 0; i >= 0; i--, j++) reloc.c[j] = eloc.c[i];
                if (!findErrors(reloc, srcLen)) return 1;
                if (errors.length == 0) return 1;
                for (int i = 0; i < errors.length; i++) erasures.append(errors.c[i]);
                correctErrata(syndromes, erasures, msgIn);
            }
            msgOut.length = msgLength;
            System.arraycopy(msgOut.c, 0, dst, 0, msgLength);
            return 0;
        }

        void calcSyndromes(Poly msg) {
            Poly synd = syndromes;
            synd.length = eccLength + 1;
            synd.c[0] = 0;
            for (int i = 1; i < eccLength + 1; i++) synd.c[i] = polyEval(msg, pow(2, i - 1));
        }

        void findErrataLocator(Poly epos) {
            Poly errataLoc = erasuresLoc, mulp = tpoly1, addp = tpoly2, apol = tpoly3, temp = tpoly4;
            errataLoc.length = 1;
            errataLoc.c[0] = 1;
            mulp.length = 1;
            addp.length = 2;
            for (int i = 0; i < epos.length; i++) {
                mulp.c[0] = 1;
                addp.c[0] = pow(2, epos.c[i]);
                addp.c[1] = 0;
                polyAdd(mulp, addp, apol);
                polyMul(errataLoc, apol, temp);
                errataLoc.copyFrom(temp);
            }
        }

        void findErrorEvaluator(Poly synd, Poly errataLoc, Poly dst, int ecclen) {
            Poly mulp = tpoly1;
            polyMul(synd, errataLoc, mulp);
            Poly divisor = tpoly2;
            divisor.length = ecclen + 2;
            divisor.reset();
            divisor.c[0] = 1;
            polyDiv(mulp, divisor, dst);
        }

        void correctErrata(Poly synd, Poly errPos, Poly msgInP) {
            Poly cPos = coefPos, corrected = msgOut;
            cPos.length = errPos.length;
            for (int i = 0; i < errPos.length; i++) cPos.c[i] = (msgInP.length - 1 - errPos.c[i]) & 0xff;
            findErrataLocator(cPos);
            Poly errataLoc = erasuresLoc;
            Poly rsynd = tpoly3;
            rsynd.length = synd.length;
            for (int i = synd.length - 1, j = 0; i >= 0; i--, j++) rsynd.c[j] = synd.c[i];
            Poly reEval = tpoly4;
            findErrorEvaluator(rsynd, errataLoc, reEval, errataLoc.length - 1);
            Poly eEval = errEval;
            eEval.length = reEval.length;
            for (int i = reEval.length - 1, j = 0; i >= 0; i--, j++) eEval.c[j] = reEval.c[i];
            Poly X = tpoly1;
            X.length = 0;
            for (int i = 0; i < cPos.length; i++) {
                int l = 255 - cPos.c[i];
                X.append(pow(2, -l));
            }
            Poly E = msgE;
            E.reset();
            E.length = msgInP.length;
            Poly errLocPrimeTemp = tpoly2;
            for (int i = 0; i < X.length; i++) {
                int xiInv = inverse(X.c[i]);
                errLocPrimeTemp.length = 0;
                for (int j = 0; j < X.length; j++) {
                    if (j != i) errLocPrimeTemp.append(1 ^ mul(xiInv, X.c[j]));
                }
                int errLocPrime = 1;
                for (int j = 0; j < errLocPrimeTemp.length; j++) errLocPrime = mul(errLocPrime, errLocPrimeTemp.c[j]);
                int y = polyEval(reEval, xiInv);
                y = mul(pow(X.c[i], 1), y);
                E.c[errPos.c[i]] = div(y, errLocPrime);
            }
            polyAdd(msgInP, E, corrected);
        }

        boolean findErrorLocator(Poly synd, int eraseCount) {
            Poly errorLoc = errorsLoc, errLoc = tpoly1, oldLoc = tpoly2, temp = tpoly3, temp2 = tpoly4;
            errLoc.length = 1; oldLoc.length = 1;
            errLoc.c[0] = 1; oldLoc.c[0] = 1;
            int syndShift = 0;
            if (synd.length > eccLength) syndShift = synd.length - eccLength;
            for (int i = 0; i < eccLength - eraseCount; i++) {
                int K = (i + syndShift) & 0xff;
                int delta = synd.c[K];
                for (int j = 1; j < errLoc.length; j++) {
                    int index = errLoc.length - j - 1;
                    delta ^= mul(errLoc.c[index], synd.c[(K - j) & 0xff]);
                }
                oldLoc.append(0);
                if (delta != 0) {
                    if (oldLoc.length > errLoc.length) {
                        polyScale(oldLoc, temp, delta);
                        polyScale(errLoc, oldLoc, inverse(delta));
                        errLoc.copyFrom(temp);
                    }
                    polyScale(oldLoc, temp, delta);
                    polyAdd(errLoc, temp, temp2);
                    errLoc.copyFrom(temp2);
                }
            }
            int shift = 0;
            while (errLoc.length != 0 && errLoc.c[shift] == 0) shift++;
            long errs = (errLoc.length - shift - 1) & 0xffffffffL;
            if (((errs - eraseCount) * 2 + eraseCount) > eccLength) return false;
            System.arraycopy(errLoc.c, shift, errorLoc.c, 0, errLoc.length - shift);
            errorLoc.length = errLoc.length - shift;
            return true;
        }

        boolean findErrors(Poly errorLoc, int msgInSize) {
            Poly err = errors;
            int errs = errorLoc.length - 1;
            err.length = 0;
            for (int i = 0; i < msgInSize; i++) {
                if (polyEval(errorLoc, pow(2, i)) == 0) err.append(msgInSize - 1 - i);
            }
            return err.length == errs;
        }

        void calcForneySyndromes(Poly synd, Poly erasuresPos, int msgInSize) {
            Poly forneySynd = forney;
            forneySynd.reset();
            forneySynd.set(synd.c, 1, synd.length - 1, 0);
            // no erasures are used by ggwave
        }
    }
}
