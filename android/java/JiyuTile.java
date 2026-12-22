package com.hiddify.hiddify;

import android.app.PendingIntent;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;

public final class JiyuTile extends TileService {
    static void refresh(Context context) {
        requestListeningState(context, new ComponentName(context, JiyuTile.class));
    }

    @Override public void onStartListening() { update(); }

    @Override public void onClick() {
        unlockAndRun(() -> {
            switch (JiyuVpn.state) {
                case "Disconnected":
                    Intent open = new Intent(this, NotificationConnectActivity.class)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                    if (Build.VERSION.SDK_INT >= 34) {
                        startActivityAndCollapse(PendingIntent.getActivity(this, 3, open, PendingIntent.FLAG_IMMUTABLE));
                    } else {
                        startActivityAndCollapse(open);
                    }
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

    private void update() {
        Tile tile = getQsTile();
        if (tile == null) return;
        String state = JiyuVpn.state;
        tile.setState("Disconnected".equals(state) ? Tile.STATE_INACTIVE
            : "Stopping".equals(state) ? Tile.STATE_UNAVAILABLE : Tile.STATE_ACTIVE);
        if (Build.VERSION.SDK_INT >= 29) tile.setSubtitle(state);
        tile.updateTile();
    }
}
