package org.sonarlink.mobile;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;

/**
 * Desktop-JVM bridge for test/cross_fss3.py (not part of the APK): builds and reads the same chat and
 * transfer frames as the app, so they can be checked against SonarLink desktop (Python).
 *   chat-enc PASSWORD TEXT             -> frames of an encrypted chat message
 *   chat-dec PASSWORD < frames         -> the decrypted text
 *   file-enc MODE PASSWORD NAME PATH   -> transfer frames (MODE 0 not encrypted, 1 password)
 *   file-dec PASSWORD < frames         -> name, size and SHA-256 of the received file
 */
public final class SonarTestBridge {
    public static void main(String[] a) throws Exception {
        switch (a[0]) {
            case "chat-enc":
                for (String f : SonarCrypto.aesMessage(a[2], a[1].toCharArray()).frames) System.out.println(f);
                break;
            case "chat-dec": {
                SonarCrypto.ChatAssembler as = new SonarCrypto.ChatAssembler();
                for (String line : stdin()) {
                    SonarCrypto.ChatEvent e = as.feed(line, System.currentTimeMillis());
                    if (e != null) System.out.println(SonarCrypto.aesOpen(SonarCrypto.b64(e.payload), a[1].toCharArray()));
                }
                break;
            }
            case "file-enc": {
                byte[] data = Files.readAllBytes(Paths.get(a[4]));
                byte[] payload = Fss3.packFile(a[3], data);
                List<String> f = "0".equals(a[1]) ? SonarCrypto.buildTransfer(SonarCrypto.TYPE_TEXT_FILE, payload)
                        : SonarCrypto.buildTransfer(SonarCrypto.TYPE_FSS3,
                        Fss3.encryptWithPassword(payload, Fss3.CONTENT_FILE, a[2]));
                for (String x : f) System.out.println(x);
                break;
            }
            case "file-dec": {
                SonarCrypto.TransferAssembler t = new SonarCrypto.TransferAssembler();
                for (String line : stdin()) {
                    SonarCrypto.TransferEvent e = t.feed(line, System.currentTimeMillis());
                    if (e.what == SonarCrypto.TransferEvent.ERROR) System.out.println("ERROR " + e.message);
                    if (e.what != SonarCrypto.TransferEvent.DONE) continue;
                    byte[] p = e.payload;
                    if (SonarCrypto.TYPE_FSS3.equals(e.type)) p = (byte[]) Fss3.decrypt(p, a[1])[1];
                    Object[] nf = Fss3.unpackFile(p);
                    byte[] d = (byte[]) nf[1];
                    System.out.println(e.type + " " + nf[0] + " " + d.length + " " + SonarCrypto.sha256Hex(d));
                }
                break;
            }
            default:
                throw new IllegalArgumentException(a[0]);
        }
    }

    private static List<String> stdin() throws Exception {
        List<String> out = new ArrayList<>();
        BufferedReader r = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        for (String l; (l = r.readLine()) != null; ) if (!l.trim().isEmpty()) out.add(l.trim());
        return out;
    }
}
