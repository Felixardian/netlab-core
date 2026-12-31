package net.netlab.probe.contract;

import java.io.IOException;
import static net.netlab.probe.contract.UnderlayBridge.*;

/** Offline host-JVM check. All inputs are synthetic, in memory and loopback-only. */
public final class BridgeCheck implements UnderlayBridge.Host {
    private static native int exercise(long handle);
    private int mode;
    private int calls;
    private long expected;
    public boolean prepare(int fd, long epoch) {
        if (fd < 0 || epoch != expected) throw new AssertionError();
        calls++;
        if (mode == 2) throw new IllegalStateException();
        return mode == 0;
    }
    public byte[][] resolve(String name, long epoch) throws IOException {
        if (!name.equals("offline.invalid") || epoch != expected) throw new AssertionError();
        if (mode == 3) throw new IOException();
        if (mode == 4) return new byte[][]{new byte[7]};
        byte[] v6 = new byte[16];
        v6[15] = 1;
        return new byte[][]{new byte[]{127,0,0,1}, v6};
    }
    private static void check(boolean condition) {
        if (!condition) throw new AssertionError();
    }
    public static void main(String[] args) {
        System.load(args[0]);
        BridgeCheck host = new BridgeCheck();
        check(nativeCreate(null) == 0);
        long id = nativeCreate(host);
        check(id > 0 && nativeNetworkEvent(id, 0, UP) == -1 && nativeNetworkEvent(id,1,9) == -1);
        check(nativeNetworkEvent(id, 1, UP) == PROBE_PCP);
        host.expected = 1;
        check(exercise(id) == 0 && nativeLastProtectFailure(id) == 0);
        check(nativePortmap(id, 1, FAILED, PCP, 0, 0) == PROBE_NAT_PMP);
        check(nativePortmap(id, 1, FOUND, NAT_PMP, 0, 0) == RENEW_NAT_PMP);
        check(nativePortmap(id, 1, GRANTED, NAT_PMP, 30001, 60) == (30 << 8));
        check(nativeNetworkEvent(id, 2, DEFAULT_CHANGED) == (RELEASE | PROBE_PCP));
        check(nativeNetworkEvent(id, 2, DOWN) == -1 && nativePortmap(id,1,RETRY,0,0,0) == -1);
        host.expected = 2;
        host.mode = 1;
        check(exercise(id) == 1 && nativeLastProtectFailure(id) == 2);
        host.mode = 2;
        check(exercise(id) == 1 && host.calls == 3);
        host.mode = 3;
        check(exercise(id) == -1);
        host.mode = 4;
        check(exercise(id) == -1 && host.calls == 3);
        check(nativeNetworkEvent(id, 3, DNS_CHANGED) == PROBE_PCP);
        check(nativeNetworkEvent(id, 4, DOWN) == 0 && exercise(id) == -1);
        check(nativeNetworkEvent(id, 5, UP) == PROBE_PCP);
        host.mode = 0;
        host.expected = 5;
        check(exercise(id) == 0 && host.calls == 4);
        check(nativeClose(id) == 0 && nativeClose(id) == -1);
        check(nativeNetworkEvent(id, 6, UP) == -1 && exercise(id) == -1);
        for (int round = 0; round < 128; round++) {
            long next = nativeCreate(host);
            check(next > id && nativeNetworkEvent(next, 1, UP) == PROBE_PCP);
            check(nativeClose(next) == 0);
            id = next;
        }
        System.out.println("JNI bridge PASS");
    }
}
