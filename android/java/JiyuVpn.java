package com.hiddify.hiddify;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.VpnService;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.provider.Settings;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructPollfd;
import android.widget.Toast;
import app.hiddify.com.R;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.util.concurrent.atomic.AtomicReference;
import org.json.JSONException;
import org.json.JSONObject;

public final class JiyuVpn extends VpnService {
    static { System.loadLibrary("jiyu_android"); }
    static final String DEFAULT_DNS = "1.1.1.1";
    static final String STOP = "app.hiddify.com.STOP";
    static volatile String state = "Disconnected";
    static volatile String profile = "";
    static final AtomicReference<String> error = new AtomicReference<>("");
    private static final String CHANNEL = "jiyu-vpn";
    private static final int NOTIFICATION = 11;
    // what was connected last, sealed: a config has its keys; and what tells one from another
    private static final String LAST = "last-connected";
    static final String LAST_KEY = "last-connected-key";
    private final Handler main = new Handler(Looper.getMainLooper());
    private volatile ParcelFileDescriptor shutdown;
    private boolean running;
    private volatile boolean patient;
    private boolean destroyed;
    private String title = "";
    private Notification.Builder connectedNotification;
    private String shownTraffic;
    private final Runnable trafficUpdate = new Runnable() {
        @Override public void run() {
            if (connectedNotification == null) return;
            showTraffic();
            main.postDelayed(this, 1000);
        }
    };

    private native String runTunnel(int control, String config, String data, String dns);
    private native String sampleTraffic();
    // has the window look at what Android says now, not at its next turn
    static native void wake();

    static void setState(Context context, String next) {
        state = next;
        JiyuTile.refresh(context);
    }

    /** Keeps `config` for a connect with no app open; "": there is none that needs no app. */
    static void remember(Context context, String key, String config) {
        boolean kept = ProtonAccount.seal(context, LAST, config).isEmpty();
        context.getSharedPreferences("jiyu", MODE_PRIVATE).edit().putString(LAST_KEY, kept ? key : "").apply();
    }

    /** What was connected last, or is picked since; "": what there is only connects from the app. */
    static String last(Context context) {
        String config = ProtonAccount.unseal(context, LAST);
        try {
            long until = new JSONObject(config).optLong("until");
            return until > 0 && until < System.currentTimeMillis() / 1000 ? "" : config;
        } catch (JSONException e) {
            return "";
        }
    }

    static boolean start(Context context, String config) { return start(context, config, false); }

    /** `patient`: it tries again until it is connected once, as the network may not be there yet. */
    private static boolean start(Context context, String config, boolean patient) {
        setState(context, "Connecting");
        try {
            context.startForegroundService(new Intent(context, JiyuVpn.class).putExtra("config", config).putExtra("patient", patient));
            return true;
        } catch (RuntimeException e) {
            setState(context, "Disconnected");
            return false;
        }
    }

    /** Connects what last() says, without a word; false: it takes an activity. */
    static boolean startLast(Context context) { return startLast(context, false); }

    static boolean startLast(Context context, boolean patient) {
        String config = last(context);
        return !config.isEmpty() && (proxyOnly(config) || prepare(context) == null) && start(context, config, patient);
    }

    /** What Jiyu's notifications are written on, in white or in black: Android sees to that. */
    static int paper(Context context) {
        return context.getSharedPreferences("jiyu", MODE_PRIVATE).getBoolean("dark", true) ? 0xff000000 : 0xffffffff;
    }

    private Notification.Builder notification(String says) {
        int flags = PendingIntent.FLAG_IMMUTABLE;
        PendingIntent open = PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class), flags);
        PendingIntent stop = PendingIntent.getService(this, 1, new Intent(this, JiyuVpn.class).setAction(STOP), flags);
        getSystemService(NotificationManager.class).createNotificationChannel(
            new NotificationChannel(CHANNEL, "VPN", NotificationManager.IMPORTANCE_LOW));
        Notification.Builder notification = new Notification.Builder(this, CHANNEL)
            .setContentTitle(title.isEmpty() ? says : says + " to " + title).setOngoing(true).setOnlyAlertOnce(true)
            .setShowWhen(false).setSmallIcon(R.drawable.status).setColor(paper(this)).setColorized(true).setContentIntent(open)
            .addAction(new Notification.Action.Builder(null, "Disconnect", stop).build());
        // Android 12 holds one back for 10 s otherwise
        if (Build.VERSION.SDK_INT >= 31) notification.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE);
        return notification;
    }

    static boolean proxyOnly(String config) {
        try {
            JSONObject settings = new JSONObject(config).optJSONObject("settings");
            return settings != null && "proxy".equals(settings.optString("inbound-mode"));
        } catch (JSONException | NullPointerException e) {
            return false;
        }
    }

    /** Whether Android blocks what does not go through its Always-on VPN, and that is Jiyu. */
    static boolean killSwitch(Context context) {
        try {
            // isLockdownEnabled() says no while the VPN is down; every app may read this, on Android 8 to 16
            return Settings.Secure.getInt(context.getContentResolver(), "always_on_vpn_lockdown", 0) != 0 && prepare(context) == null;
        } catch (RuntimeException e) {
            return false;
        }
    }

    @Override public int onStartCommand(Intent intent, int flags, int id) {
        if (intent != null && STOP.equals(intent.getAction())) {
            disconnect();
            return START_NOT_STICKY;
        }
        // none of ours: Android starts it, as its Always-on VPN or again after the process died (no intent then)
        String given = intent == null ? null : intent.getStringExtra("config");
        int after = given == null || killSwitch(this) ? START_STICKY : START_NOT_STICKY;
        if (running) return after;
        String config = given == null ? last(this) : given;
        setState(this, "Connecting");
        ParcelFileDescriptor[] pipe = null;
        try {
            JSONObject request = config.isEmpty() ? new JSONObject() : new JSONObject(config);
            title = request.optString("title");
            startForeground(NOTIFICATION, notification("Connecting").build());
            if (config.isEmpty()) {
                finish("Open Jiyu and connect once.");
                return START_NOT_STICKY;
            }
            if (!proxyOnly(config) && prepare(this) != null) throw new IOException();
            JSONObject settings = request.optJSONObject("settings");
            profile = settings == null ? "" : settings.optString("builtin-profile");
            // the Keystore takes its time
            new Thread(() -> remember(this, request.optString("key"), config)).start();
            pipe = ParcelFileDescriptor.createPipe();
            shutdown = pipe[1];
            running = true;
            patient = intent != null && intent.getBooleanExtra("patient", false);
            final ParcelFileDescriptor control = pipe[0];
            new Thread(() -> run(control, config), "Jiyu VPN").start();
        } catch (IOException | JSONException | RuntimeException e) {
            if (pipe != null) close(pipe[0]);
            finish("Cannot open the Android VPN interface.");
            return START_NOT_STICKY;
        }
        return after;
    }

    // Rust calls this after discovering the selected tunnel's addresses. A detached descriptor
    // is owned by Rust. The app UID stays outside the interface for all upstream sockets.
    static String networkDns(Context context) {
        ConnectivityManager manager = context.getSystemService(ConnectivityManager.class);
        android.net.Network network = manager.getActiveNetwork();
        if (network == null) return "";
        android.net.LinkProperties link = manager.getLinkProperties(network);
        if (link == null) return "";
        String fallback = "";
        for (java.net.InetAddress ip : link.getDnsServers()) {
            if (ip.isLoopbackAddress() || ip.isLinkLocalAddress() || "172.19.0.53".equals(ip.getHostAddress())) continue;
            if (ip instanceof java.net.Inet4Address) return ip.getHostAddress();
            fallback = ip.getHostAddress();
        }
        return fallback;
    }

    private boolean networkHasIpv6() {
        ConnectivityManager manager = getSystemService(ConnectivityManager.class);
        android.net.Network network = manager.getActiveNetwork();
        if (network == null) return false;
        android.net.LinkProperties link = manager.getLinkProperties(network);
        if (link == null) return false;
        for (android.net.RouteInfo route : link.getRoutes()) {
            if (route.isDefaultRoute() && route.getDestination().getAddress() instanceof java.net.Inet6Address) {
                for (android.net.LinkAddress address : link.getLinkAddresses()) {
                    java.net.InetAddress ip = address.getAddress();
                    if (ip instanceof java.net.Inet6Address && !ip.isLinkLocalAddress()
                            && !ip.isLoopbackAddress() && !ip.isAnyLocalAddress()) return true;
                }
            }
        }
        return false;
    }

    private String networkDns() { return networkDns(this); }

    private int establishTunnel(String addresses, int mtu, String dns) {
        if (shutdown == null || prepare(this) != null) return -1;
        try {
            Builder builder = new Builder().setSession("Jiyu").setMtu(mtu).setBlocking(false)
                .addDnsServer(dns).addDisallowedApplication(getPackageName());
            for (String cidr : addresses.split(",")) {
                String[] pair = cidr.split("/", 2);
                builder.addAddress(pair[0], Integer.parseInt(pair[1]));
                builder.addRoute(pair[0].contains(":") ? "::" : "0.0.0.0", 0);
            }
            try (ParcelFileDescriptor tunnel = builder.establish()) {
                return tunnel == null ? -1 : tunnel.detachFd();
            }
        } catch (IOException | PackageManager.NameNotFoundException | RuntimeException e) {
            return -1;
        }
    }

    // Android exposes application ownership to the active VPN on Android 10+.
    private String connectionPackages(boolean tcp, String src, int sport, String dst, int dport) {
        if (Build.VERSION.SDK_INT < 29) return "";
        try {
            ConnectivityManager network = getSystemService(ConnectivityManager.class);
            int uid = network.getConnectionOwnerUid(tcp ? 6 : 17,
                new InetSocketAddress(src, sport), new InetSocketAddress(dst, dport));
            if (uid < 0) return "";
            String[] packages = getPackageManager().getPackagesForUid(uid);
            return packages == null ? "" : String.join("\n", packages);
        } catch (RuntimeException e) {
            return "";
        }
    }

    private void run(ParcelFileDescriptor control, String config) {
        String result;
        try (ParcelFileDescriptor cancel = control) {
            String dns = getSharedPreferences("jiyu", MODE_PRIVATE).getString("dns", DEFAULT_DNS);
            result = runTunnel(cancel.getFd(), config, getFilesDir().getAbsolutePath(), dns);
            // Android starts its Always-on VPN once: behind the kill switch, trying again is ours to do
            while (!result.isEmpty() && (patient || killSwitch(this))) {
                result = stoppedAfter(cancel, result) ? "" : runTunnel(cancel.getFd(), config, getFilesDir().getAbsolutePath(), dns);
            }
        } catch (RuntimeException | IOException e) {
            result = "VPN stopped unexpectedly.";
        }
        final String message = result;
        main.post(() -> { if (!destroyed) finish(message); });
    }

    /** Says why it failed and waits before the next try; true: stopped meanwhile. */
    private boolean stoppedAfter(ParcelFileDescriptor control, String why) {
        main.post(() -> {
            if (destroyed || shutdown == null) return;
            stopTrafficUpdates();
            error.set(why);
            setState(this, "Connecting");
            getSystemService(NotificationManager.class).notify(NOTIFICATION, notification("Connecting").setContentText(why).build());
        });
        StructPollfd closed = new StructPollfd();
        closed.fd = control.getFileDescriptor();
        closed.events = (short) OsConstants.POLLIN;
        try {
            // disconnect() closes the other end
            return Os.poll(new StructPollfd[] { closed }, 5000) != 0;
        } catch (ErrnoException e) {
            return true;
        }
    }

    // Called by Rust once both the proxy addresses and the stack are ready.
    private void onReady() {
        main.post(() -> {
            if (destroyed || shutdown == null) return;
            error.set("");
            patient = false;
            setState(this, "Connected");
            connectedNotification = notification("Connected");
            shownTraffic = null;
            showTraffic();
            main.postDelayed(trafficUpdate, 1000);
        });
    }

    private void showTraffic() {
        String traffic = sampleTraffic();
        if (traffic.equals(shownTraffic)) return;
        shownTraffic = traffic;
        getSystemService(NotificationManager.class).notify(NOTIFICATION,
            connectedNotification.setContentText(traffic).setStyle(new Notification.BigTextStyle().bigText(traffic)).build());
    }

    private void stopTrafficUpdates() {
        main.removeCallbacks(trafficUpdate);
        connectedNotification = null;
    }

    private static void close(ParcelFileDescriptor descriptor) {
        if (descriptor != null) {
            try { descriptor.close(); } catch (IOException ignored) {}
        }
    }

    private void finish(String message) {
        stopTrafficUpdates();
        running = false;
        close(shutdown);
        shutdown = null;
        if (!message.isEmpty()) {
            error.set(message);
            // connected by the tile: there is no page to say why it did not
            if (!MainActivity.focused) Toast.makeText(this, "Jiyu: " + message, Toast.LENGTH_LONG).show();
        }
        setState(this, "Disconnected");
        profile = "";
        stopForeground(STOP_FOREGROUND_REMOVE);
        stopSelf();
    }

    private void disconnect() {
        if (!running) { finish(""); return; }
        stopTrafficUpdates();
        setState(this, "Stopping");
        // gone with the tap, not once every carrier has said its goodbye
        stopForeground(STOP_FOREGROUND_REMOVE);
        // Closing the write end wakes Rust even if no TUN packets are arriving.
        close(shutdown);
        shutdown = null;
    }

    @Override public void onRevoke() { main.post(this::disconnect); }

    @Override public void onDestroy() {
        destroyed = true;
        stopTrafficUpdates();
        close(shutdown);
        shutdown = null;
        setState(this, "Disconnected");
        profile = "";
        super.onDestroy();
    }
}
