package com.hiddify.hiddify;

import android.app.PendingIntent;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;

public final class JiyuTile extends TileService {
    // the one that is shown now
    private static JiyuTile shown;

    /** Tells the tile of a new state. Android passes nothing on to one that listens already, as it does once it was tapped. */
    static void refresh(Context context) {
        if (shown != null) shown.update();
        else requestListeningState(context, new ComponentName(context, JiyuTile.class));
    }

    @Override public void onStartListening() {
        shown = this;
        update();
    }

    @Override public void onStopListening() { shown = null; }

    @Override public void onDestroy() {
        shown = null;
        super.onDestroy();
    }

    @Override public void onClick() {
        unlockAndRun(() -> {
            switch (JiyuVpn.state) {
                case "Disconnected":
                    if (!JiyuVpn.startLast(this)) open();
                    break;
                case "Connecting":
                case "Connected":
                    startService(new Intent(this, JiyuVpn.class).setAction(JiyuVpn.STOP));
                    break;
                default:
                    break;
            }
        });
    }

    private void open() {
        Intent open = new Intent(this, NotificationConnectActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        if (Build.VERSION.SDK_INT >= 34) {
            startActivityAndCollapse(PendingIntent.getActivity(this, 3, open, PendingIntent.FLAG_IMMUTABLE));
        } else {
            startActivityAndCollapse(open);
        }
    }

    private void update() {
        Tile tile = getQsTile();
        if (tile == null) return;
        String state = JiyuVpn.state;
        boolean on = "Connected".equals(state) || "Connecting".equals(state);
        tile.setState(on ? Tile.STATE_ACTIVE : Tile.STATE_INACTIVE);
        if (Build.VERSION.SDK_INT >= 29) tile.setSubtitle(state);
        tile.updateTile();
    }
}
