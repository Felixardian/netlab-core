package net.netlab.probe;

import android.app.Activity;
import android.os.Bundle;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.graphics.Typeface;

public final class ProbeActivity extends Activity {
    private TextView state;
    private Button again;
    private LinearLayout panel;

    private TextView line(String text, int size, int color, boolean bold) {
        TextView v = new TextView(this);
        v.setText(text);
        v.setTextSize(size);
        v.setTextColor(color);
        v.setLineSpacing(0, 1.22f);
        if (bold) v.setTypeface(Typeface.DEFAULT_BOLD);
        int pad = (int) (10 * getResources().getDisplayMetrics().density);
        v.setPadding(0, pad, 0, pad);
        panel.addView(v);
        return v;
    }

    @Override public void onCreate(Bundle stateBundle) {
        super.onCreate(stateBundle);
        ScrollView page = new ScrollView(this);
        page.setBackgroundColor(0xfff3f6fa);
        panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.VERTICAL);
        int pad = (int) (26 * getResources().getDisplayMetrics().density);
        panel.setPadding(pad, pad * 3, pad, pad * 2);
        page.addView(panel);
        line("NETLAB     /     120      •      ARM64", 13, 0xff176a61, true);
        line("Rust 节点离线验证", 28, 0xff12243c, true);
        line("加载 JNI 库，用内存链路验证 TCP 和 UDP 往返。", 16, 0xff41556a, false);
        state = line("", 19, 0xff176a61, true);
        state.setAccessibilityLiveRegion(1);
        again = new Button(this);
        again.setText("重新验证");
        again.setOnClickListener(v -> execute());
        panel.addView(again);
        line("无需密钥或网络权限。结果仅在本机显示，不会验证真实注册或 VPN 切网。", 14, 0xff41556a, false);
        setContentView(page);
        execute();
    }

    private void execute() {
        again.setEnabled(false);
        state.setText("正在验证…");
        new Thread(() -> {
            String result;
            try {
                System.loadLibrary("tailscale_slice");
                int rc = SliceProbe.run();
                result = "JNI     PASS\n" + (rc == 0 ? "TCP + UDP     PASS" :
                    (rc == 1 ? "Runtime     FAIL" : (rc == 2 ? "Timeout     FAIL" :
                    (rc == 4 ? "Native panic     FAIL" : "TCP + UDP     FAIL"))));
            } catch (LinkageError | SecurityException e) {
                result = "JNI     FAIL";
            }
            String summary = result;
            runOnUiThread(() -> {
                if (isDestroyed() || isFinishing()) return;
                state.setTextColor(summary.contains("FAIL") ? 0xffaa3428 : 0xff11634e);
                state.setText(summary);
                again.setEnabled(true);
            });
        }).start();
    }
}
