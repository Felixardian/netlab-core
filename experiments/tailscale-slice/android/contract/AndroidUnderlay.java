package net.netlab.probe.contract;

import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import java.io.IOException;
import java.net.InetAddress;

// Host callback example. The selector and Device lifecycle belong to the embedding app.
// One instance per VPN service. The host publishes serialized, complete snapshots
// of its selected non-VPN network. A negative/zero generation never authorizes I/O.
public final class AndroidUnderlay implements UnderlayBridge.Host {
    private static final class Snapshot {
        final long epoch;
        final Network network;
        Snapshot(long epoch, Network network) {
            this.epoch = epoch;
            this.network = network;
        }
    }

    private final VpnService service;
    private volatile Snapshot active = new Snapshot(0, null);
    private boolean stopped;

    public AndroidUnderlay(VpnService service) {
        this.service = java.util.Objects.requireNonNull(service);
    }

    // Called by a serialized selector, not by unfiltered onAvailable callbacks.
    // Pass null on loss. Stale callbacks cannot bring an old network back.
    public synchronized boolean publish(long epoch, Network network, NetworkCapabilities caps) {
        if (stopped || epoch <= active.epoch) return false;
        boolean valid = network != null && caps != null &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET);
        active = new Snapshot(epoch, valid ? network : null);
        return valid;
    }

    public synchronized void revoke() {
        stopped = true;
        active = new Snapshot(active.epoch, null);
    }

    // Rust retains ownership and must not close or reuse the fd during this call.
    // Rust must close on any failure and recheck epoch before connect or first send.
    public boolean prepare(int fd, long epoch) {
        Snapshot current = active;
        if (fd < 0 || current.network == null || current.epoch != epoch) return false;
        try {
            if (!service.protect(fd)) return false;
            try (ParcelFileDescriptor copy = ParcelFileDescriptor.fromFd(fd)) {
                current.network.bindSocket(copy.getFileDescriptor());
            }
            return active == current;
        } catch (IOException | RuntimeException failed) {
            return false;
        }
    }

    // Blocking worker only. No system resolver fallback on loss or cancellation.
    public byte[][] resolve(String host, long epoch) throws IOException {
        Snapshot current = active;
        if (current.network == null || current.epoch != epoch || host == null || host.isEmpty()) {
            throw new IOException("underlay unavailable");
        }
        InetAddress[] values = current.network.getAllByName(host);
        byte[][] addresses = new byte[values.length][];
        for (int i = 0; i < values.length; i++) addresses[i] = values[i].getAddress();
        if (active != current || addresses.length == 0) throw new IOException("stale resolution");
        return addresses;
    }
}
