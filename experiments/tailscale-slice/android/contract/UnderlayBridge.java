package net.netlab.probe.contract;

import java.io.IOException;

/** Rust bridge. The caller loads libtailscale_slice and owns the lifecycle. */
public final class UnderlayBridge {
    private UnderlayBridge() {}
    public interface Host {
        boolean prepare(int fd, long epoch);
        byte[][] resolve(String host, long epoch) throws IOException;
    }

    public static final int UP = 1, DOWN = 2, DEFAULT_CHANGED = 3, DNS_CHANGED = 4;
    public static final int PCP = 1, NAT_PMP = 2, UPNP = 3;
    public static final int RETRY = 0, FOUND = 1, FAILED = 2, GRANTED = 3, EXPIRED = 4, RENEW_FAILED = 5;
    public static final int RELEASE = 1, PROBE_PCP = 2, PROBE_NAT_PMP = 4, PROBE_UPNP = 8;
    public static final int RENEW_PCP = 16, RENEW_NAT_PMP = 32, RENEW_UPNP = 64;

    public static native long nativeCreate(Host host);
    public static native int nativeNetworkEvent(long id, long epoch, int event);
    public static native long nativePortmap(long id, long epoch, int result, int protocol, int port, int ttl);
    public static native long nativeLastProtectFailure(long id);
    public static native int nativeClose(long id);
}
