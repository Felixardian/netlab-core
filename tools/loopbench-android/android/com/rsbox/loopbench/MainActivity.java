package com.rsbox.loopbench;

import android.app.Activity;
import android.graphics.Typeface;
import android.os.Build;
import android.os.Bundle;
import android.view.Gravity;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.util.Locale;

public class MainActivity extends Activity {
    static {
        System.loadLibrary("loopbench");
    }

    /** mode 0 = up/encrypt, 1 = down/decrypt. Returns payload Gbit/s. */
    private native double nativeRun(int connections, int mode, int warmupMs, int measureMs);

    private TextView output;
    private Button startButton;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = (int) (16 * getResources().getDisplayMetrics().density);
        root.setPadding(pad, pad, pad, pad);

        TextView title = new TextView(this);
        title.setText("RsBox 回环测速");
        title.setTextSize(24);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        root.addView(title);

        TextView sub = new TextView(this);
        sub.setText("手机内部 AES-128-GCM 加密隧道上限\n包 4064 字节 · 1/4/8/32 连接 · 每档热身 1 秒 + 采样 10 秒\n不走 TUN / Wi-Fi / 服务器，测的是加密+内存搬运上限\n全程约 90 秒，手机会发热，测时别充电别切后台");
        sub.setTextSize(14);
        root.addView(sub);

        startButton = new Button(this);
        startButton.setText("开始测速");
        startButton.setTextSize(18);
        root.addView(startButton);

        output = new TextView(this);
        output.setTypeface(Typeface.MONOSPACE);
        output.setTextSize(16);
        output.setGravity(Gravity.START);
        output.setText("\n" + Build.MANUFACTURER + " " + Build.MODEL
                + " · " + Runtime.getRuntime().availableProcessors() + " 核\n点开始测速");
        ScrollView scroll = new ScrollView(this);
        scroll.addView(output);
        root.addView(scroll);

        setContentView(root);

        startButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                startButton.setEnabled(false);
                startButton.setText("测速中…");
                new Thread(new Runnable() {
                    @Override
                    public void run() {
                        runAll();
                    }
                }).start();
            }
        });
    }

    private void show(final String text) {
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                output.setText(text);
            }
        });
    }

    private void runAll() {
        int[] conns = {1, 4, 8, 32};
        double[] down = new double[4];
        double[] up = new double[4];
        StringBuilder sb = new StringBuilder();
        sb.append(Build.MANUFACTURER).append(' ').append(Build.MODEL)
          .append(" · ").append(Runtime.getRuntime().availableProcessors()).append(" 核\n\n");
        sb.append("连接     下行        上行\n");
        show(sb.toString());

        for (int i = 0; i < conns.length; i++) {
            show(sb.toString() + conns[i] + " 条  下行测速中…");
            down[i] = nativeRun(conns[i], 1, 1000, 10000);
            show(sb.toString() + conns[i] + " 条  上行测速中…");
            up[i] = nativeRun(conns[i], 0, 1000, 10000);
            sb.append(String.format(Locale.US, "%2d 条  %6.2f Gbit/s  %6.2f Gbit/s\n",
                    conns[i], down[i], up[i]));
            show(sb.toString());
        }

        double downAvg = (down[0] + down[1] + down[2] + down[3]) / 4.0;
        double upAvg = (up[0] + up[1] + up[2] + up[3]) / 4.0;
        sb.append(String.format(Locale.US, "平均   %6.2f Gbit/s  %6.2f Gbit/s\n\n", downAvg, upAvg));
        sb.append("口径：4064B 包复制进缓冲 + AES-128-GCM\n");
        sb.append("（内核同款 aes-gcm crate），上行=加密，\n");
        sb.append("下行=解密验签；只算载荷，不含 16B tag。\n");
        sb.append("截图发回即可。");
        show(sb.toString());

        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                startButton.setEnabled(true);
                startButton.setText("再测一次");
            }
        });
    }
}
