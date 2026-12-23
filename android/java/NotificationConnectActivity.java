package com.hiddify.hiddify;

import android.app.Activity;
import android.content.Intent;
import android.net.VpnService;
import android.os.Bundle;

/** Connects what was connected last where the tile alone may not: Android's own question, or a start it wants an activity for. */
public final class NotificationConnectActivity extends Activity {
    private String last;

    @Override protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        last = JiyuVpn.last(this);
        // made again under Android's question, whose answer is still to come
        if (saved != null) return;
        if (!"Disconnected".equals(JiyuVpn.state)) {
            finish();
        } else if (last.isEmpty()) {
            // nothing that connects without the app: it does, with the profile picked there
            MainActivity.notificationConnect.set(true);
            startActivity(new Intent(this, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
            finish();
        } else {
            Intent consent = JiyuVpn.proxyOnly(last) ? null : VpnService.prepare(this);
            if (consent == null) onActivityResult(0, RESULT_OK, null);
            else startActivityForResult(consent, 0);
        }
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        if (result == RESULT_OK) JiyuVpn.start(this, last);
        finish();
    }
}
