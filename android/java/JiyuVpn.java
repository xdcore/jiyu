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
    private static final int IDLE_NOTIFICATION = 12;
    static final String NOTIFICATION_PREF = "vpn-notification";
    private final Handler main = new Handler(Looper.getMainLooper());
    private volatile ParcelFileDescriptor shutdown;
    private boolean running;
    private boolean destroyed;
    private Notification.Builder connectedNotification;
    private String shownSpeed;
    private final Runnable trafficUpdate = new Runnable() {
        @Override public void run() {
            if (connectedNotification == null) return;
            showSpeed(sampleTraffic());
            main.postDelayed(this, 1000);
        }
    };

    private native String runTunnel(int control, String config, String data, String dns);
    private native String sampleTraffic();

    static void setState(Context context, String next) {
        state = next;
        JiyuTile.refresh(context);
    }

    private static NotificationManager vpnNotifications(Context context) {
        NotificationManager manager = context.getSystemService(NotificationManager.class);
        manager.createNotificationChannel(
            new NotificationChannel(CHANNEL, "VPN", NotificationManager.IMPORTANCE_LOW));
        return manager;
    }

    private static Notification.Builder notification(Context context, boolean idle) {
        int flags = PendingIntent.FLAG_IMMUTABLE;
        PendingIntent open = PendingIntent.getActivity(context, 0, new Intent(context, MainActivity.class), flags);
        PendingIntent action = idle
            ? PendingIntent.getActivity(context, 2, new Intent(context, NotificationConnectActivity.class), flags)
            : PendingIntent.getService(context, 1, new Intent(context, JiyuVpn.class).setAction(STOP), flags);
        return new Notification.Builder(context, CHANNEL)
            .setContentTitle("Jiyu VPN").setContentText(state).setOngoing(true).setOnlyAlertOnce(true)
            .setShowWhen(false).setSmallIcon(R.drawable.status).setContentIntent(open)
            .addAction(new Notification.Action.Builder(null, idle ? "Connect" : "Disconnect", action).build());
    }

    static void refreshIdleNotification(Context context) {
        NotificationManager manager = vpnNotifications(context);
        boolean enabled = context.getSharedPreferences("jiyu", MODE_PRIVATE).getBoolean(NOTIFICATION_PREF, false);
        if (enabled && "Disconnected".equals(state) && manager.areNotificationsEnabled()) {
            manager.notify(IDLE_NOTIFICATION, notification(context, true).build());
        } else {
            manager.cancel(IDLE_NOTIFICATION);
        }
    }

    static boolean proxyOnly(String config) {
        try {
            JSONObject settings = new JSONObject(config).optJSONObject("settings");
            return settings != null && "proxy".equals(settings.optString("inbound-mode"));
        } catch (JSONException | NullPointerException e) {
            return false;
        }
    }

    @Override public int onStartCommand(Intent intent, int flags, int id) {
        if (intent == null || STOP.equals(intent.getAction())) {
            disconnect();
            return START_NOT_STICKY;
        }
        if (running) return START_NOT_STICKY;
        String config = intent.getStringExtra("config");
        setState(this, "Connecting");
        vpnNotifications(this).cancel(IDLE_NOTIFICATION);
        startForeground(NOTIFICATION, notification(this, false).build());
        ParcelFileDescriptor[] pipe = null;
        try {
            if (config == null || (!proxyOnly(config) && prepare(this) != null)) throw new IOException();
            JSONObject settings = new JSONObject(config).optJSONObject("settings");
            profile = settings == null ? "" : settings.optString("builtin-profile");
            pipe = ParcelFileDescriptor.createPipe();
            shutdown = pipe[1];
            running = true;
            final ParcelFileDescriptor control = pipe[0];
            new Thread(() -> run(control, config), "Jiyu VPN").start();
        } catch (IOException | JSONException | RuntimeException e) {
            if (pipe != null) close(pipe[0]);
            finish("Cannot open the Android VPN interface.");
        }
        return START_NOT_STICKY;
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
        } catch (RuntimeException | IOException e) {
            result = "VPN stopped unexpectedly.";
        }
        final String message = result;
        main.post(() -> { if (!destroyed) finish(message); });
    }

    // Called by Rust once both the proxy addresses and the stack are ready.
    private void onReady() {
        main.post(() -> {
            if (destroyed || shutdown == null) return;
            setState(this, "Connected");
            connectedNotification = notification(this, false);
            shownSpeed = "";
            showSpeed("↓ 0 B/s    ↑ 0 B/s");
            main.postDelayed(trafficUpdate, 1000);
        });
    }

    private void showSpeed(String speed) {
        if (speed.equals(shownSpeed)) return;
        shownSpeed = speed;
        getSystemService(NotificationManager.class).notify(NOTIFICATION,
            connectedNotification.setContentText(speed).build());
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
        if (!message.isEmpty()) error.set(message);
        setState(this, "Disconnected");
        profile = "";
        stopForeground(STOP_FOREGROUND_REMOVE);
        refreshIdleNotification(this);
        stopSelf();
    }

    private void disconnect() {
        if (!running) { finish(""); return; }
        stopTrafficUpdates();
        setState(this, "Stopping");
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
