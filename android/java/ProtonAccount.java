package com.hiddify.hiddify;

import android.app.AlertDialog;
import android.content.Context;
import android.content.res.Configuration;
import android.net.Uri;
import android.net.http.SslError;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.StatFs;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import android.view.inputmethod.InputMethodInfo;
import android.view.inputmethod.InputMethodManager;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceError;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.webkit.SslErrorHandler;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.Locale;
import java.util.TimeZone;
import java.util.concurrent.atomic.AtomicReference;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import org.json.JSONArray;
import org.json.JSONObject;
import org.json.JSONTokener;

final class ProtonAccount {
    private static final String ALIAS = "JiyuProtonAccount";
    private static final String HOST = "vpn-api.proton.me";
    private static final String INSTALL_LISTENER =
        "(function(){if(location.origin!=='https://vpn-api.proton.me'||window.jiyuCaptchaInstalled)return;"
        + "window.jiyuCaptchaInstalled=true;window.addEventListener('message',function(e){"
        + "if(e.origin!==location.origin)return;let d=e.data;if(typeof d==='string'){try{d=JSON.parse(d);}catch(_){return;}}"
        + "if(d&&d.type==='pm_captcha'&&typeof d.token==='string')window.jiyuCaptchaAnswer=d.token;});})()";
    private final Context context;
    private final Handler main = new Handler(Looper.getMainLooper());
    private final AtomicReference<String> captchaEvent = new AtomicReference<>("");

    ProtonAccount(Context context) {
        this.context = context;
    }

    String device() {
        try {
            Configuration configuration = context.getResources().getConfiguration();
            Locale locale = configuration.getLocales().get(0);
            TimeZone timezone = TimeZone.getDefault();
            JSONArray keyboards = new JSONArray();
            InputMethodManager ime = context.getSystemService(InputMethodManager.class);
            if (ime != null) {
                for (InputMethodInfo keyboard : ime.getEnabledInputMethodList()) keyboards.put(keyboard.getPackageName());
            }
            long storage = new StatFs(context.getFilesDir().getPath()).getTotalBytes();
            JSONObject frame = new JSONObject()
                .put("v", "2.0.7")
                .put("appLang", Locale.getDefault().getLanguage())
                .put("timezone", timezone.getID())
                .put("deviceName", modelHash(Build.MODEL + "/" + Build.BRAND + " " + Build.DEVICE))
                .put("regionCode", locale.getCountry())
                .put("timezoneOffset", -timezone.getOffset(System.currentTimeMillis()) / 60_000)
                .put("isJailbreak", rooted())
                .put("preferredContentSize", Float.toString(configuration.fontScale))
                .put("storageCapacity", Math.round(storage / 10_000_000.0) / 100.0)
                .put("isDarkmodeOn", (configuration.uiMode & Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES)
                .put("keyboards", keyboards);
            String name = ("Android " + Build.VERSION.RELEASE + "; " + Build.BRAND + " " + Build.MODEL).replaceAll("[^ -~]", "?");
            return new JSONObject().put("device", name).put("model", Build.MODEL)
                .put("frame", frame.toString()).toString();
        } catch (Exception e) {
            return "";
        }
    }

    private static boolean rooted() {
        if (Build.TAGS != null && Build.TAGS.contains("test-keys")) return true;
        for (String file : new String[]{"/system/app/Superuser.apk", "/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su"}) {
            if (new File(file).exists()) return true;
        }
        return false;
    }

    private static long modelHash(String value) {
        long hash = 0;
        long coefficient = 0;
        for (byte b : value.getBytes(StandardCharsets.UTF_8)) {
            coefficient = coefficient == 0 ? 1 : coefficient * 7 % 100_000_007;
            hash += b * coefficient;
        }
        return hash;
    }

    private static SecretKey key(boolean create) throws Exception {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        SecretKey key = (SecretKey) store.getKey(ALIAS, null);
        if (key != null || !create) return key;
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        generator.init(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256).build());
        return generator.generateKey();
    }

    String load() { return unseal(context, ALIAS); }

    /** What was sealed under a name, "" when nothing was. */
    static String unseal(Context context, String name) {
        String stored = context.getSharedPreferences("jiyu", Context.MODE_PRIVATE).getString(name, "");
        if (stored.isEmpty()) return "";
        try {
            String[] parts = stored.split(":", 2);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key(false), new GCMParameterSpec(128, Base64.decode(parts[0], Base64.NO_WRAP)));
            return new String(cipher.doFinal(Base64.decode(parts[1], Base64.NO_WRAP)), StandardCharsets.UTF_8);
        } catch (Exception e) {
            return "ERROR";
        }
    }

    String save(String account) { return seal(context, ALIAS, account); }

    static String seal(Context context, String name, String account) {
        android.content.SharedPreferences.Editor editor = context.getSharedPreferences("jiyu", Context.MODE_PRIVATE).edit();
        try {
            if (account.isEmpty()) return editor.remove(name).commit() ? "" : "Could not clear the Proton session.";
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key(true));
            String encrypted = Base64.encodeToString(cipher.getIV(), Base64.NO_WRAP) + ":" +
                Base64.encodeToString(cipher.doFinal(account.getBytes(StandardCharsets.UTF_8)), Base64.NO_WRAP);
            return editor.putString(name, encrypted).commit() ? "" : "Could not store the Proton session.";
        } catch (Exception e) {
            return "Could not store the Proton session in Android Keystore.";
        }
    }

    String pollCaptcha() {
        return captchaEvent.getAndSet("");
    }

    void showCaptcha(String url) {
        Uri uri = Uri.parse(url);
        if (!trusted(uri) || !"/core/v4/captcha".equals(uri.getPath())) {
            captchaEvent.set("cancel");
            return;
        }
        WebView web = new WebView(context);
        web.getSettings().setJavaScriptEnabled(true);
        web.getSettings().setDomStorageEnabled(true);
        web.getSettings().setAllowFileAccess(false);
        web.getSettings().setAllowContentAccess(false);
        AlertDialog dialog = new AlertDialog.Builder(context).setTitle("Proton verification")
            .setView(web).setNegativeButton("Cancel", null).create();
        web.setWebViewClient(new WebViewClient() {
            @Override public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                return request.isForMainFrame() && !trusted(request.getUrl());
            }

            @Override public void onPageFinished(WebView view, String page) {
                if (trusted(Uri.parse(page))) view.evaluateJavascript(INSTALL_LISTENER, null);
            }

            @Override public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
                handler.cancel();
                if (url.equals(error.getUrl())) fail("Android WebView rejected the Proton verification certificate.");
            }

            @Override public void onReceivedError(WebView view, WebResourceRequest request, WebResourceError error) {
                if (request.isForMainFrame()) fail(error.getErrorCode() == ERROR_FAILED_SSL_HANDSHAKE
                    ? "Android WebView could not establish TLS for Proton verification."
                    : "Android WebView could not load Proton verification.");
            }

            private void fail(String message) {
                if (captchaEvent.compareAndSet("", "error\n" + message)) dialog.dismiss();
            }
        });
        Runnable poll = new Runnable() {
            @Override public void run() {
                if (!dialog.isShowing()) return;
                web.evaluateJavascript("location.origin==='https://vpn-api.proton.me'?(window.jiyuCaptchaAnswer||null):null", answer -> {
                    if (!dialog.isShowing()) return;
                    try {
                        Object token = new JSONTokener(answer).nextValue();
                        if (token instanceof String && !((String) token).isEmpty()) {
                            captchaEvent.set("token\n" + token);
                            dialog.dismiss();
                            return;
                        }
                    } catch (Exception ignored) {}
                    main.postDelayed(this, 250);
                });
            }
        };
        dialog.setOnDismissListener(d -> {
            captchaEvent.compareAndSet("", "cancel");
            main.removeCallbacks(poll);
            web.stopLoading();
            web.destroy();
        });
        dialog.show();
        web.loadUrl(url);
        main.post(poll);
    }

    private static boolean trusted(Uri uri) {
        return "https".equals(uri.getScheme()) && HOST.equals(uri.getHost())
            && (uri.getPort() == -1 || uri.getPort() == 443);
    }
}
