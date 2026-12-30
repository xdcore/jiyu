package com.hiddify.hiddify;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/** Connects what was connected last once the phone has started, where the user wants it. */
public final class JiyuBoot extends BroadcastReceiver {
    static final String CONNECT = "connect-on-start";

    @Override public void onReceive(Context context, Intent intent) {
        if (Intent.ACTION_BOOT_COMPLETED.equals(intent.getAction()) && "Disconnected".equals(JiyuVpn.state)
                && context.getSharedPreferences("jiyu", Context.MODE_PRIVATE).getBoolean(CONNECT, false)) {
            JiyuVpn.startLast(context, true);
        }
    }
}
