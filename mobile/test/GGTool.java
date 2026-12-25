import org.sonarlink.mobile.GGWave;
import java.io.*; import java.nio.*; import java.nio.file.*; import java.util.*;
public class GGTool {
  public static void main(String[] a) throws Exception {
    if (a[0].equals("enc")) {
      byte[] payload = Files.readAllBytes(Paths.get(a[1]));
      float[] w = new GGWave().encode(payload, Integer.parseInt(a[2]), Integer.parseInt(a[3]));
      ByteBuffer bb = ByteBuffer.allocate(w.length*4).order(ByteOrder.LITTLE_ENDIAN);
      for (float f : w) bb.putFloat(f);
      Files.write(Paths.get(a[4]), bb.array());
    } else {
      byte[] raw = Files.readAllBytes(Paths.get(a[1]));
      FloatBuffer fb = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN).asFloatBuffer();
      float[] s = new float[fb.remaining()]; fb.get(s);
      int chunk = a.length > 2 ? Integer.parseInt(a[2]) : 4096;
      GGWave g = new GGWave();
      for (int i = 0; i < s.length; i += chunk) {
        for (byte[] p : g.decode(s, i, Math.min(chunk, s.length - i))) System.out.println(HexFormat.of().formatHex(p));
      }
    }
  }
}
