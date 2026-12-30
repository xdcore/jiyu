package com.hiddify.hiddify;

import android.Manifest;
import android.app.NativeActivity;
import android.content.pm.PackageManager;
import android.content.res.Configuration;
import android.os.Build;
import android.window.OnBackInvokedCallback;
import android.window.OnBackInvokedDispatcher;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.VpnService;
import android.net.Uri;
import android.os.Bundle;
import android.os.SystemClock;
import android.provider.Settings;
import android.util.Base64;
import android.view.KeyEvent;
import android.view.View;
import android.widget.Toast;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.security.SecureRandom;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

public final class MainActivity extends NativeActivity {
    private static final int VPN = 71;
    private static final int EXPORT = 72;
    private static final int NOTIFICATIONS = 73;
    private static final int IMPORT = 74;
    static final AtomicBoolean notificationConnect = new AtomicBoolean();
    static boolean focused;
    private final AtomicBoolean left = new AtomicBoolean();
    private final AtomicLong lastBack = new AtomicLong();
    private long handledBack;
    private OnBackInvokedCallback backCallback;
    private final ProtonAccount proton = new ProtonAccount(this);
    private String pending;
    private String export;
    // the copy of the text file picked, until Rust takes it
    private final AtomicReference<String> imported = new AtomicReference<>("");

    private SharedPreferences prefs() {
        return getSharedPreferences("jiyu", MODE_PRIVATE);
    }

    private void styleBars(boolean dark) {
        int background = dark ? 0xff000000 : 0xffffffff;
        getWindow().setStatusBarColor(background);
        getWindow().setNavigationBarColor(background);
        View decor = getWindow().getDecorView();
        int lightBars = View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR | View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR;
        decor.setSystemUiVisibility((decor.getSystemUiVisibility() & ~lightBars) | (dark ? 0 : lightBars));
    }

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        styleBars(prefs().getBoolean("dark", true));
        if (Build.VERSION.SDK_INT >= 33) {
            backCallback = this::onBackPressed;
            getOnBackInvokedDispatcher().registerOnBackInvokedCallback(
                OnBackInvokedDispatcher.PRIORITY_DEFAULT, backCallback);
        }
    }

    // the notification bar is over it, or another app: the tile may be tapped next
    @Override public void onWindowFocusChanged(boolean focus) {
        super.onWindowFocusChanged(focus);
        focused = focus;
        if (!focus) left.set(true);
    }

    @Override public boolean dispatchKeyEvent(KeyEvent event) {
        // NativeActivity forwards keys into its native queue. Own Back before
        // an unhandled native key runs Android's default Activity action.
        if (event.getKeyCode() == KeyEvent.KEYCODE_BACK) {
            if (event.getAction() == KeyEvent.ACTION_UP && !event.isCanceled()) onBackPressed();
            return true;
        }
        return super.dispatchKeyEvent(event);
    }

    @Override public void onBackPressed() { queueBack(); }

    private void queueBack() {
        // NativeActivity and the framework can both report one physical Back.
        long time = SystemClock.uptimeMillis();
        lastBack.updateAndGet(previous -> time - previous < 120 ? previous : time);
        JiyuVpn.wake();
    }

    @Override protected void onDestroy() {
        if (Build.VERSION.SDK_INT >= 33 && backCallback != null) {
            getOnBackInvokedDispatcher().unregisterOnBackInvokedCallback(backCallback);
        }
        super.onDestroy();
    }

    // the system's: dark or light, and the colour it takes of the wallpaper
    private String look() {
        boolean night = (getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES;
        return (night ? "dark " : "light ") + Integer.toHexString(Build.VERSION.SDK_INT >= 31 ? getColor(android.R.color.system_accent1_500) : 0);
    }

    // Slint runs on the NativeActivity thread. Only touch Android views on the main looper.
    public String invoke(String command, String data) {
        switch (command) {
            // all that Rust looks at a few times a second, by one call: a line each, the error last as it may have several
            case "tick": {
                long requested = lastBack.get();
                boolean back = requested != handledBack;
                handledBack = requested;
                return String.join("\n", back ? "yes" : "", left.getAndSet(false) ? "yes" : "",
                    notificationConnect.getAndSet(false) ? "yes" : "", look(), imported.getAndSet(""),
                    JiyuVpn.state, JiyuVpn.error.getAndSet(""));
            }
            case "queue-back":
                queueBack();
                return "";
            case "last-key":
                return prefs().getString(JiyuVpn.LAST_KEY, "");
            case "remember": {
                int key = data.indexOf('\n');
                JiyuVpn.remember(this, data.substring(0, key), data.substring(key + 1));
                return "";
            }
            case "connect-on-start":
                prefs().edit().putBoolean(JiyuBoot.CONNECT, !data.isEmpty()).apply();
                return "";
            case "get-dns":
                return prefs().getString("dns", JiyuVpn.DEFAULT_DNS);
            case "kill-switch":
                return JiyuVpn.killSwitch(this) ? "yes" : "";
            case "network-dns":
                return JiyuVpn.networkDns(this);
            case "look":
                return look();
            case "proton-active-profile":
                return "Connected".equals(JiyuVpn.state) ? JiyuVpn.profile : "";
            case "proton-device":
                return proton.device();
            case "proton-account-load":
                return proton.load();
            case "proton-account-save":
                return proton.save(data);
            case "proton-captcha-poll":
                return proton.pollCaptcha();
            case "new-key":
                byte[] key = new byte[32];
                new SecureRandom().nextBytes(key);
                return Base64.encodeToString(key, Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
        }
        runOnUiThread(() -> {
            if (isFinishing() || isDestroyed()) return;
            switch (command) {
                case "proton-captcha":
                    proton.showCaptcha(data);
                    break;
                case "open-url": {
                    Uri uri = Uri.parse(data);
                    if ("https".equals(uri.getScheme())) launch(new Intent(Intent.ACTION_VIEW, uri));
                    break;
                }
                case "security-settings":
                    launch(new Intent(Settings.ACTION_SECURITY_SETTINGS));
                    break;
                case "vpn-settings":
                    launch(new Intent(Settings.ACTION_VPN_SETTINGS));
                    break;
                case "export":
                    int separator = data.indexOf('\n');
                    if (separator < 1 || export != null) break;
                    String name = data.substring(0, separator);
                    export = data.substring(separator + 1);
                    try {
                        startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT)
                            .addCategory(Intent.CATEGORY_OPENABLE).setType("application/octet-stream")
                            .putExtra(Intent.EXTRA_TITLE, name), EXPORT);
                    } catch (RuntimeException e) {
                        export = null;
                        Toast.makeText(this, "Could not open the file picker.", Toast.LENGTH_SHORT).show();
                    }
                    break;
                case "import":
                    try {
                        startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT)
                            .addCategory(Intent.CATEGORY_OPENABLE).setType("text/*"), IMPORT);
                    } catch (RuntimeException e) {
                        Toast.makeText(this, "Could not open the file picker.", Toast.LENGTH_SHORT).show();
                    }
                    break;
                case "work":
                    try {
                        JiyuWork.show(this, data);
                    } catch (RuntimeException e) {
                        // begun as the app left the screen: it goes on for as long as Android lets it
                    }
                    break;
                case "move-to-background":
                    moveTaskToBack(true);
                    break;
                case "set-theme":
                    boolean dark = "dark".equals(data);
                    prefs().edit().putBoolean("dark", dark).apply();
                    styleBars(dark);
                    break;
                case "start":
                    if (pending != null || !"Disconnected".equals(JiyuVpn.state)) return;
                    pending = data;
                    try {
                        Intent consent = JiyuVpn.proxyOnly(data) ? null : VpnService.prepare(this);
                        if (consent != null) startActivityForResult(consent, VPN);
                        else connect();
                    } catch (RuntimeException e) {
                        pending = null;
                        JiyuVpn.error.set("Android could not prepare the VPN.");
                    }
                    break;
                case "stop":
                    startService(new Intent(this, JiyuVpn.class).setAction(JiyuVpn.STOP));
                    break;
            }
        });
        return "";
    }

    private void launch(Intent intent) {
        try {
            startActivity(intent);
        } catch (RuntimeException e) {
            Toast.makeText(this, "No Android app can open this action.", Toast.LENGTH_SHORT).show();
        }
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == EXPORT) {
            String content = export;
            export = null;
            if (result == RESULT_OK && content != null && data != null && data.getData() != null) {
                try (OutputStream file = getContentResolver().openOutputStream(data.getData(), "wt")) {
                    if (file == null) throw new IOException();
                    file.write(content.getBytes(StandardCharsets.UTF_8));
                } catch (IOException | RuntimeException e) {
                    Toast.makeText(this, "Could not write the selected file.", Toast.LENGTH_SHORT).show();
                }
            }
            return;
        }
        if (request == IMPORT) {
            if (result != RESULT_OK || data == null || data.getData() == null) return;
            File copy = new File(getCacheDir(), "import.txt");
            try (InputStream file = getContentResolver().openInputStream(data.getData())) {
                if (file == null) throw new IOException();
                Files.copy(file, copy.toPath(), StandardCopyOption.REPLACE_EXISTING);
                imported.set(copy.getPath());
            } catch (IOException | RuntimeException e) {
                Toast.makeText(this, "Could not read the selected file.", Toast.LENGTH_SHORT).show();
            }
            return;
        }
        if (request != VPN) return;
        if (result == RESULT_OK && pending != null) connect();
        else {
            pending = null;
            JiyuVpn.error.set("VPN permission was not granted.");
        }
    }

    private void connect() {
        if (!JiyuVpn.start(this, pending)) JiyuVpn.error.set("Android could not start the VPN.");
        pending = null;
        // without it the connection has no notification; Android asks twice at most
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[] { Manifest.permission.POST_NOTIFICATIONS }, NOTIFICATIONS);
        }
    }
}
