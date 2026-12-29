package com.hiddify.hiddify;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.net.wifi.WifiManager;
import android.os.IBinder;
import android.os.PowerManager;
import app.hiddify.com.R;

/** Keeps the process, its processor and its network awake while a scan or a server test runs, the screen off or not. */
public final class JiyuWork extends Service {
    private static final String CHANNEL = "jiyu-work";
    private static final int NOTIFICATION = 13;
    private static String shown = "";
    private PowerManager.WakeLock processor;
    private WifiManager.WifiLock wifi;

    /** What runs, as the notification says it; empty: nothing any more. */
    static void show(Context context, String text) {
        Intent service = new Intent(context, JiyuWork.class);
        boolean starts = shown.isEmpty();
        shown = text;
        if (text.isEmpty()) {
            context.stopService(service);
        } else if (starts) {
            context.startForegroundService(service);
        } else {
            context.getSystemService(NotificationManager.class).notify(NOTIFICATION, notification(context));
        }
    }

    private static Notification notification(Context context) {
        PendingIntent open = PendingIntent.getActivity(context, 0, new Intent(context, MainActivity.class), PendingIntent.FLAG_IMMUTABLE);
        return new Notification.Builder(context, CHANNEL).setContentTitle("Jiyu is at work").setContentText(shown)
            .setStyle(new Notification.BigTextStyle().bigText(shown)).setOngoing(true).setOnlyAlertOnce(true)
            .setShowWhen(false).setSmallIcon(R.drawable.status).setColor(JiyuVpn.paper(context)).setColorized(true).setContentIntent(open).build();
    }

    @Override public void onCreate() {
        super.onCreate();
        getSystemService(NotificationManager.class).createNotificationChannel(
            new NotificationChannel(CHANNEL, "Scans and tests", NotificationManager.IMPORTANCE_LOW));
        processor = getSystemService(PowerManager.class).newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "jiyu:work");
        processor.acquire();
        wifi = getApplicationContext().getSystemService(WifiManager.class).createWifiLock(WifiManager.WIFI_MODE_FULL_HIGH_PERF, "jiyu:work");
        wifi.acquire();
    }

    @Override public int onStartCommand(Intent intent, int flags, int id) {
        startForeground(NOTIFICATION, notification(this));
        // over before it began
        if (shown.isEmpty()) stopSelf();
        return START_NOT_STICKY;
    }

    @Override public void onDestroy() {
        processor.release();
        wifi.release();
        super.onDestroy();
    }

    @Override public IBinder onBind(Intent intent) { return null; }
}
