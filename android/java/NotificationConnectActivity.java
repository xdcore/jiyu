package com.hiddify.hiddify;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;

// Notification and Quick Settings actions use this private entry point.
public final class NotificationConnectActivity extends Activity {
    @Override protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        if ("Disconnected".equals(JiyuVpn.state)) {
            MainActivity.notificationConnect.set(true);
            startActivity(new Intent(this, MainActivity.class)
                .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP));
        }
        finish();
    }
}
