package net.netlab.probe;

// JVM smoke test uses the same Java declaration and native entry point.
public final class HostCheck {
    public static void main(String[] args) {
        System.loadLibrary("tailscale_slice");
        for (int i = 0; i < 3; i++) {
            if (SliceProbe.run() != 0) throw new AssertionError("offline FAIL");
        }
        System.out.println("JNI PASS");
    }
}
