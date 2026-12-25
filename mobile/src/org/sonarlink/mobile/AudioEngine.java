package org.sonarlink.mobile;

import android.media.AudioAttributes;
import android.media.AudioFormat;
import android.media.AudioManager;
import android.media.AudioRecord;
import android.media.AudioTrack;
import android.media.MediaRecorder;
import android.os.Handler;
import android.os.Looper;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * Microphone listening and speaker sending with the ggwave modem (48 kHz float, protocol Fast,
 * volume 80, 1 s of silence between frames: the same settings as SonarLink desktop).
 * Listening and sending run on their own threads; callbacks arrive on the main thread.
 * Audio is processed in memory only and never recorded to storage.
 */
final class AudioEngine {
    interface Listener {
        void onFrame(String text);
        void onLevel(float level, boolean receiving);
        void onListenError(String message);
    }

    interface SendDone {
        void done(String error);   // null = sent
    }

    static final long FRAME_GAP_MS = 1000;
    /** One encoder for sending and estimates (each GGWave instance holds ~9 MB of decoder buffers). */
    private static GGWave encoder;

    private static synchronized float[] waveform(String frame) {
        if (encoder == null) encoder = new GGWave();
        return encoder.encode(frame.getBytes(StandardCharsets.UTF_8), SonarCrypto.PROTOCOL_ID, SonarCrypto.VOLUME);
    }
    private final Handler ui = new Handler(Looper.getMainLooper());
    private volatile boolean listening;
    private Thread listenThread;
    private volatile boolean sending, stopSending;
    private Thread sendThread;

    boolean isListening() { return listening; }
    boolean isSending() { return sending; }

    // ---------------------------------------------------------------- listening

    void startListening(final Listener l) {
        if (listening) return;
        listening = true;
        listenThread = new Thread(() -> listenLoop(l), "sonarlink-listen");
        listenThread.start();
    }

    void stopListening() {
        listening = false;
        Thread t = listenThread;
        listenThread = null;
        if (t != null) {
            t.interrupt();
            try { t.join(1500); } catch (InterruptedException ignored) { }
        }
    }

    private AudioRecord openRecorder(int bytes) {
        // VOICE_RECOGNITION avoids noise suppression and echo cancelling, which damage the tones.
        int[] sources = {MediaRecorder.AudioSource.VOICE_RECOGNITION, MediaRecorder.AudioSource.MIC};
        for (int src : sources) {
            try {
                AudioRecord r = new AudioRecord(src, GGWave.SAMPLE_RATE, AudioFormat.CHANNEL_IN_MONO,
                        AudioFormat.ENCODING_PCM_FLOAT, bytes);
                if (r.getState() == AudioRecord.STATE_INITIALIZED) return r;
                r.release();
            } catch (Exception ignored) {
                // try the next source
            }
        }
        return null;
    }

    private void listenLoop(final Listener l) {
        int min = AudioRecord.getMinBufferSize(GGWave.SAMPLE_RATE, AudioFormat.CHANNEL_IN_MONO, AudioFormat.ENCODING_PCM_FLOAT);
        int bytes = Math.max(min, GGWave.SAMPLES_PER_FRAME * 4 * 8);
        AudioRecord rec = null;
        try {
            rec = openRecorder(bytes);
            if (rec == null) {
                post(() -> l.onListenError("The microphone could not be opened. Close other apps that use it and "
                        + "try again."));
                listening = false;
                return;
            }
            rec.startRecording();
            GGWave gg = new GGWave();
            float[] buf = new float[GGWave.SAMPLES_PER_FRAME * 4];
            long lastLevel = 0;
            float peak = 0;
            while (listening) {
                int n = rec.read(buf, 0, buf.length, AudioRecord.READ_BLOCKING);
                if (n < 0) {
                    post(() -> l.onListenError("The microphone stopped working. Try again."));
                    break;
                }
                if (n == 0) continue;
                float sum = 0;
                for (int i = 0; i < n; i++) sum += buf[i] * buf[i];
                peak = Math.max(peak, (float) Math.sqrt(sum / n));
                List<byte[]> got = gg.decode(buf, 0, n);
                for (byte[] g : got) {
                    final String text = new String(g, StandardCharsets.UTF_8);
                    post(() -> { if (listening) l.onFrame(text); });
                }
                long now = System.currentTimeMillis();
                if (now - lastLevel > 120) {
                    final float lv = Math.min(1f, peak * 8f);
                    final boolean rx = gg.isReceiving();
                    post(() -> { if (listening) l.onLevel(lv, rx); });
                    peak = 0;
                    lastLevel = now;
                }
            }
        } catch (final Exception e) {
            post(() -> l.onListenError("The microphone could not be used. Try again."));
        } finally {
            if (rec != null) {
                try { rec.stop(); } catch (Exception ignored) { }
                rec.release();
            }
            listening = false;
        }
    }

    // ---------------------------------------------------------------- sending

    /** Plays each frame as one ggwave message, with 1 s of silence between frames. */
    void send(final List<String> frames, final SendDone done) {
        if (sending) {
            done.done("another transmission is in progress");
            return;
        }
        sending = true;
        stopSending = false;
        sendThread = new Thread(() -> {
            String err = null;
            AudioTrack track = null;
            try {
                for (int i = 0; i < frames.size() && !stopSending; i++) {
                    float[] w = waveform(frames.get(i));
                    if (track != null) track.release();
                    track = new AudioTrack.Builder()
                            .setAudioAttributes(new AudioAttributes.Builder()
                                    .setUsage(AudioAttributes.USAGE_MEDIA)
                                    .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION).build())
                            .setAudioFormat(new AudioFormat.Builder()
                                    .setEncoding(AudioFormat.ENCODING_PCM_FLOAT)
                                    .setSampleRate(GGWave.SAMPLE_RATE)
                                    .setChannelMask(AudioFormat.CHANNEL_OUT_MONO).build())
                            .setTransferMode(AudioTrack.MODE_STATIC)
                            .setBufferSizeInBytes(w.length * 4).build();
                    track.write(w, 0, w.length, AudioTrack.WRITE_BLOCKING);
                    track.play();
                    long ms = w.length * 1000L / GGWave.SAMPLE_RATE;
                    long end = System.currentTimeMillis() + ms + 150;
                    while (!stopSending && System.currentTimeMillis() < end) Thread.sleep(40);
                    track.stop();
                    if (i < frames.size() - 1) {
                        long gap = System.currentTimeMillis() + FRAME_GAP_MS;
                        while (!stopSending && System.currentTimeMillis() < gap) Thread.sleep(40);
                    }
                }
                if (stopSending) err = "stopped";
            } catch (Exception e) {
                err = "the speaker could not be used";
            } finally {
                if (track != null) {
                    try { track.release(); } catch (Exception ignored) { }
                }
                sending = false;
            }
            final String fe = err;
            post(() -> done.done(fe));
        }, "sonarlink-send");
        sendThread.start();
    }

    void stopSending() {
        stopSending = true;
    }

    /** Seconds needed to play the frames (estimate for the user). */
    static int estimateSeconds(List<String> frames) {
        long samples = 0;
        for (String f : frames) samples += waveform(f).length;
        return (int) Math.ceil(samples / (double) GGWave.SAMPLE_RATE + (frames.size() - 1) * FRAME_GAP_MS / 1000.0);
    }

    void shutdown() {
        stopSending();
        stopListening();
    }

    private void post(Runnable r) {
        ui.post(r);
    }

    static boolean speakerLow(android.content.Context c) {
        AudioManager am = (AudioManager) c.getSystemService(android.content.Context.AUDIO_SERVICE);
        if (am == null) return false;
        int max = am.getStreamMaxVolume(AudioManager.STREAM_MUSIC);
        return max > 0 && am.getStreamVolume(AudioManager.STREAM_MUSIC) * 2 < max;
    }
}
