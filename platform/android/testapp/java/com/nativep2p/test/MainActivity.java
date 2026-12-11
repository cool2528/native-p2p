package com.nativep2p.test;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;

import com.nativep2p.NativeP2P;

import java.io.File;
import java.io.FileWriter;
import java.nio.charset.StandardCharsets;

/**
 * Minimal runtime harness: answers on the SDK data plane and writes the
 * outcome to result.txt in the app-specific external files directory so CI
 * can assert on it without log scraping. Not a shipping example UI.
 */
public class MainActivity extends Activity implements NativeP2P.Listener {
    private NativeP2P session;
    private volatile boolean reported;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        TextView view = new TextView(this);
        view.setText("NativeP2P android runtime test");
        setContentView(view);

        final String host = getIntent().getStringExtra("signal_host");
        final int port = getIntent().getIntExtra("signal_port", 39001);
        final String room = getIntent().getStringExtra("room");
        new Thread(() -> {
            try {
                NativeP2P.Config config = new NativeP2P.Config();
                config.preset = "free-direct-norelay";
                config.signalHost = host != null ? host : "10.0.2.2";
                config.signalPort = port;
                config.signalPlain = true;
                config.room = room != null ? room : "android-e2e";
                config.offer = false;
                config.pskHex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
                config.connectTimeoutSeconds = 60;
                // No outbound STUN reachability assumptions inside the emulator:
                // host candidates over the emulated LAN are sufficient here.
                session = new NativeP2P(config, this);
                session.start();
            } catch (Exception e) {
                report("FAIL create: " + e);
            }
        }, "np2p-test-init").start();
    }

    private void report(String text) {
        if (reported) return;
        reported = true;
        try {
            File dir = getExternalFilesDir(null);
            if (dir == null) dir = getFilesDir();
            try (FileWriter writer = new FileWriter(new File(dir, "result.txt"))) {
                writer.write(text);
            }
            runOnUiThread(() -> {
                TextView view = (TextView) ((android.view.ViewGroup) getWindow().getDecorView()
                        .findViewById(android.R.id.content)).getChildAt(0);
                if (view != null) view.setText(text);
            });
        } catch (Exception ignored) {
        }
    }

    @Override public void onState(String state) { }
    @Override public void onPath(String path) { }
    @Override public void onStreamData(int streamId, byte[] data) { }
    @Override public void onStreamEof(int streamId) { }
    @Override public boolean confirmPairing(String sas) { return true; }

    @Override
    public void onDatagram(byte[] data) {
        String text = new String(data, StandardCharsets.UTF_8);
        report("PASS " + text);
        if (session != null) {
            byte[] echo = ("echo:" + text).getBytes(StandardCharsets.UTF_8);
            session.sendDatagram(echo);
        }
    }

    @Override
    public void onError(String error) {
        report("FAIL error: " + error);
    }

    @Override
    protected void onDestroy() {
        if (session != null) session.close();
        super.onDestroy();
    }
}
