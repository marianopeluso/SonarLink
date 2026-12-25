package org.sonarlink.mobile;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.app.KeyguardManager;
import android.app.ProgressDialog;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Bitmap;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.PersistableBundle;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.text.Editable;
import android.text.InputFilter;
import android.text.InputType;
import android.text.TextWatcher;
import android.view.Gravity;
import android.util.TypedValue;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.view.inputmethod.EditorInfo;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.RadioButton;
import android.widget.RadioGroup;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;
import android.widget.Toast;
import java.io.File;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * SonarLink Mobile: audio chat and small files with SonarLink desktop, forked from FSS Mobile
 * (same app lock). Encryption is by password only, in the FSS3 format of File Secure Suite 3
 * (Argon2id + AES-256-GCM): no keys, no contacts.
 */
public class MainActivity extends Activity {
    private static final String VERSION = "0.4.6";
    private static final int RC_SAVE = 5, RC_CONFIRM = 6, RC_WAV_REVEAL = 11, RC_SEND_FILE = 12, RC_OPEN_FSS3 = 13;
    private static final long EXTERNAL_GRACE_MS = 3 * 60 * 1000L;   // file picker, share sheet
    private static final long CLIP_CLEAR_MS = 15 * 1000L;
    private static final int TAB_CHAT = 0, TAB_FILES = 1;

    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final Handler ui = new Handler(Looper.getMainLooper());
    private LocalStore store;
    private QuickUnlock quick;
    private final AudioEngine audio = new AudioEngine();

    /** Unlocked session; null when locked. dbKey is the key kept behind the app lock. */
    private static final class Session {
        byte[] dbKey;
    }

    private Session s;
    private int tab = TAB_CHAT;
    private LinearLayout content;
    private Intent pendingIncoming;
    private byte[] pendingSave;
    private ProgressDialog progress;
    private final List<AlertDialog> openDialogs = new ArrayList<>();

    // ---- chat state (kept while the app is unlocked)
    private String chatMode = "";            // "" = no chat, else open / aes
    private int setupMode = 0;               // 0 open, 1 aes (selection on the setup card)
    private char[] chatPassword;             // AES: password, memory only
    private SonarCrypto.ChatAssembler assembler;
    private final List<String[]> transcript = new ArrayList<>();   // {time, who, text}
    private final List<Object[]> sendQueue = new ArrayList<>();     // {index, who, text, frames}
    private Object[] sending;
    private final List<Object[]> recentSent = new ArrayList<>();    // {time, text} plain open chunks (echo filter)
    private int chatSent, chatReceived;
    private String chatDraft = "";
    private EditText chatField;
    private TextView transcriptView, counterView, meterText;
    private ProgressBar meterBar;
    private Button sendButton;
    private ScrollView transcriptScroll;

    // ---- audio reception (Files)
    private boolean keyReceiving;
    private FileResult fileResult;        // what Files received or revealed, shown until cleared
    private SonarCrypto.TransferAssembler transfer;
    private String receiveStatus = "";
    private TextView receiveView;
    private ProgressBar receiveMeter;

    private final Runnable chatTick = new Runnable() {
        @Override public void run() {
            if (assembler != null) {
                for (SonarCrypto.Expired e : assembler.expired(System.currentTimeMillis())) {
                    if (e.kind == 'K' || e.kind == 'R') continue;
                    addLine("", "You received only " + e.got + " of " + e.total
                            + " packets of a message. Ask the other person to send it again.");
                }
            }
            if (keyReceiving && transfer != null && transfer.timedOut(System.currentTimeMillis())) {
                SonarCrypto.TransferEvent e = transfer.finish(System.currentTimeMillis());
                setReceiveStatus(e.what == SonarCrypto.TransferEvent.ERROR ? e.message : "Waiting for a transmission.");
            }
            if (!chatMode.isEmpty() || keyReceiving) ui.postDelayed(this, 1000);
        }
    };

    /** Received over sound and not yet opened, saved, copied or discarded: kept 10 minutes, also locked. */
    private final HeldContent held = new HeldContent();
    /** The time is over while the app is locked. With the password request on screen nothing is taken away. */
    private final Runnable heldExpired = () -> { if (s == null) held.forget(); };

    private static long clock() { return android.os.SystemClock.elapsedRealtime(); }

    // clipboard auto-clear
    private String clipText;
    private long clipSetAt;
    private boolean clipChangedByOthers;
    private ClipboardManager.OnPrimaryClipChangedListener clipListener;

    private final Runnable autoLock = () -> lockOrUnload("Locked automatically.");
    private final Runnable idleLock = () -> {
        if (audioActive() || this.fileSending || this.progress != null) { armIdle(); return; }   // never in the middle of a running job
        lockOrUnload("Locked after a period without activity.");
    };
    private boolean externalFlow;   // we launched another app/screen on purpose
    /** When the app went to the background, on a clock that keeps counting while the phone
     *  sleeps (elapsedRealtime), and the lock delay that applied then. The Handler timer alone
     *  is not enough: it stops while the phone is in deep sleep (screen off). */
    private long stoppedAt = -1, stoppedDelay = -1;
    private boolean backgrounded;   // the user left the app
    private boolean quickRunning;
    private Runnable authOk, authFail;
    private final Runnable clipClear = this::clearClipboardIfOurs;

    // ================================================================ lifecycle

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE);
        getWindow().setStatusBarColor(paper());
        getWindow().getDecorView().setSystemUiVisibility(View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR);
        store = new LocalStore(this);
        quick = new QuickUnlock(this);
        store.clearShareDir();
        pendingIncoming = getIntent();
        setIntent(new Intent());
        showGate();
    }

    @Override
    protected void onNewIntent(Intent i) {
        super.onNewIntent(i);
        if (s != null) {
            handleIncoming(i);
        } else {
            pendingIncoming = i;
            toast("Unlock to open the shared content.");
        }
    }

    @Override
    protected void onStart() {
        super.onStart();
        ui.removeCallbacks(autoLock);
        boolean wasAway = backgrounded;
        // Away longer than the lock delay (also while the phone slept): lock before showing anything.
        if (s != null && stoppedAt >= 0 && stoppedDelay >= 0 && appLockOn()
                && android.os.SystemClock.elapsedRealtime() - stoppedAt >= stoppedDelay) {
            lockOrUnload("Locked automatically.");
        }
        stoppedAt = stoppedDelay = -1;
        backgrounded = false;
        externalFlow = false;
        if (s != null) armIdle();
        if (s != null && inLockSetup && !quickRunning) showLockSetup();   // back from Android security settings
    }

    @Override
    protected void onStop() {
        super.onStop();
        ui.removeCallbacks(idleLock);
        if (!externalFlow) backgrounded = true;
        if (s != null && appLockOn()) {
            long delay = externalFlow ? Math.max(quick.lockDelay(), EXTERNAL_GRACE_MS) : quick.lockDelay();
            stoppedAt = android.os.SystemClock.elapsedRealtime();
            stoppedDelay = delay;
            if (delay <= 0) lockOrUnload(null); else ui.postDelayed(autoLock, delay);
        }
    }

    @Override
    public void onUserInteraction() {
        super.onUserInteraction();
        armIdle();
    }

    /** Restart the inactivity timer (touches, typing): the lock delay chosen in About. */
    private void armIdle() {
        ui.removeCallbacks(idleLock);
        if (s != null && appLockOn()) {
            ui.postDelayed(idleLock, quick.lockDelay());
        }
    }

    @Override
    protected void onDestroy() {
        ui.removeCallbacksAndMessages(null);
        if (clipText != null) clearClipboardIfOurs();
        wipeSession();
        held.forget();
        audio.shutdown();
        if (progress != null) progress.dismiss();
        worker.shutdownNow();
        super.onDestroy();
    }

    // ================================================================ gate

    /** App lock (fingerprint / PIN) turned on: the app key then lives only behind the screen lock. */
    private boolean appLockOn() {
        return quick.isEnabled() && quick.usable();
    }

    /**
     * No account and no key: the app opens with the phone's screen lock (fingerprint / face / PIN).
     * Data of earlier versions (private key, contacts) is no longer used and is deleted.
     */
    private void showGate() {
        backAction = null;
        if (store.hasKey() || store.hasContacts()) store.deleteLegacyKeysAndContacts();
        if (!quick.introSeen()) {
            showIntro(0, false);
        } else if (appLockOn()) {
            showLockScreen();        // the fingerprint / PIN prompt opens only when the user taps Unlock
        } else if (store.hasDb()) {
            openDirect();
        } else {
            openFresh();
        }
    }

    private void openDirect() {
        runBusy("Opening", () -> newSession(store.loadDb()), r -> startSession((Session) r), e -> openFresh());
    }

    private void openFresh() {
        runBusy("Preparing", () -> {
            byte[] db = new byte[32];
            new java.security.SecureRandom().nextBytes(db);
            store.saveDb(db);
            return newSession(db);
        }, r -> startSession((Session) r), this::error);
    }

    private void showLockScreen() {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        l.setGravity(Gravity.CENTER);
        l.setBackgroundColor(navy());
        l.setPadding(dp(32), dp(32), dp(32), dp(32));
        TextView t = tv("SonarLink Mobile", 24, true, Color.WHITE);
        t.setGravity(Gravity.CENTER);
        l.addView(t);
        TextView ver = tv("Version " + VERSION, 12, false, Color.rgb(147, 197, 253));
        ver.setGravity(Gravity.CENTER);
        l.addView(ver);
        TextView msg = tv("Locked. Tap Unlock to continue.", 14, false, Color.rgb(147, 197, 253));
        msg.setGravity(Gravity.CENTER);
        msg.setPadding(0, dp(12), 0, dp(20));
        l.addView(msg);
        Button q = button("Unlock", true);
        q.setOnClickListener(v -> startPinEntry());
        l.addView(q, lpMatch());
        darkNext = true;
        setContentView(l);
    }

    /** The next screen is dark blue (lock screen): status bar to match. */
    private boolean darkNext;

    @Override
    public void setContentView(View v) {
        super.setContentView(v);
        getWindow().setStatusBarColor(darkNext ? navy() : paper());
        getWindow().getDecorView().setSystemUiVisibility(darkNext ? 0 : View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR);
        darkNext = false;
    }

    // ================================================================ app lock with fingerprint / PIN

    /** Opens the app with the phone's screen lock. */
    private void startPinEntry() {
        if (quickRunning || s != null || !appLockOn()) return;
        quickRunning = true;
        authenticate("Open SonarLink Mobile", () -> runBusy("Opening", () -> {
            byte[] raw = quick.load();
            try {
                return newSession(Arrays.copyOf(raw, 32));
            } finally {
                Arrays.fill(raw, (byte) 0);
            }
        }, r -> {
            quickRunning = false;
            startSession((Session) r);
        }, e -> {
            quickRunning = false;
            if (e instanceof KeyPermanentlyInvalidatedException || e.getCause() instanceof KeyPermanentlyInvalidatedException) {
                quick.disable();
                alert("App lock", "The screen lock of the phone has changed. Create the app lock again.");
                openFresh();
            } else {
                alert("Could not unlock", "Try again.");
            }
        }), () -> quickRunning = false);
    }

    /** Ask Android to confirm the user with fingerprint/face/screen lock. */
    private void authenticate(String title, Runnable ok, Runnable fail) {
        try {
            if (Build.VERSION.SDK_INT >= 30) {
                SystemAuth30.authenticate(this, title, ok, fail);
            } else {
                KeyguardManager km = (KeyguardManager) getSystemService(Context.KEYGUARD_SERVICE);
                Intent i = km == null ? null : km.createConfirmDeviceCredentialIntent(title, "Confirm with your screen lock");
                if (i == null) {
                    fail.run();
                    return;
                }
                authOk = ok;
                authFail = fail;
                externalFlow = true;
                startActivityForResult(i, RC_CONFIRM);
            }
        } catch (Exception e) {
            authOk = authFail = null;
            fail.run();
        }
    }

    /** Turn on the app lock: the app key is moved behind the phone's screen lock. */
    private void setupPinEntry() {
        if (s == null) return;
        if (!quick.deviceSecure()) {
            alert("Screen lock needed", "Set a screen lock in the Android settings first.");
            return;
        }
        try {
            quick.createKey();
        } catch (Exception e) {
            alert("Not available", "This phone cannot create the app lock.");
            return;
        }
        final byte[] db = Arrays.copyOf(s.dbKey, 32);
        authenticate("Use your screen lock for SonarLink", () -> runBusy("Saving", () -> {
            try {
                quick.store(db);
                store.deleteDb();
                return Boolean.TRUE;
            } finally {
                Arrays.fill(db, (byte) 0);
            }
        }, x -> {
            toast("The app lock is on.");
            quick.setLockOffered(true);
            if (inLockSetup) {
                inLockSetup = false;
                showShell();
                afterSessionShown();
            }
        }, e -> {
            quick.disable();
            error(e);
        }), () -> {
            Arrays.fill(db, (byte) 0);
            quick.disable();
            toast("The app lock was not turned on.");
        });
    }

    private boolean inLockSetup;

    /** First start: protect the app with the phone's fingerprint / face / PIN. */
    private void showLockSetup() {
        inLockSetup = true;
        backAction = null;
        LinearLayout box = page();
        box.addView(space(36));
        TextView mark = tv("\uD83D\uDD12", 40, true, accent());
        mark.setGravity(Gravity.CENTER);
        box.addView(mark);
        TextView t = tv("Protect SonarLink", 26, true, navy());
        t.setGravity(Gravity.CENTER);
        box.addView(t);
        TextView sub = tv("Create the app lock to continue. SonarLink will open only with your fingerprint, face or "
                + "phone PIN.", 15, false, muted());
        sub.setGravity(Gravity.CENTER);
        sub.setPadding(dp(8), dp(8), dp(8), dp(16));
        box.addView(sub);
        if (quick.deviceSecure()) {
            Button on = button("\uD83D\uDD13  Create the app lock", true);
            on.setTextSize(16);
            on.setMinHeight(dp(60));
            on.setOnClickListener(v -> setupPinEntry());
            box.addView(on, lpMatch());
        } else {
            box.addView(warning("This phone has no screen lock. Set one in the Android settings, then come back here."));
            Button set = button("Open Android settings", true);
            set.setOnClickListener(v -> {
                try {
                    externalFlow = true;
                    startActivity(new Intent(android.provider.Settings.ACTION_SECURITY_SETTINGS));
                } catch (ActivityNotFoundException e) {
                    toast("Open Settings and then Security on the phone.");
                }
            });
            box.addView(set, lpMatch());
            Button again = button("Continue", false);
            again.setOnClickListener(v -> showLockSetup());
            box.addView(again, lpMatch());
        }
        box.addView(note("The lock is required. If you change the screen lock of the phone, the app asks you to create it "
                + "again."));
        setContentView(scroll(box));
    }

    /** Timers and "leaving the app": lock the app. */
    private void lockOrUnload(String msg) {
        if (s == null) return;
        if (appLockOn()) lock(msg);
    }


    private void startSession(Session n) {
        s = n;
        armIdle();
        tab = TAB_CHAT;
        if (!appLockOn()) {
            showLockSetup();        // the app lock (fingerprint / PIN) is required: SonarLink must stay private
            return;
        }
        showShell();
        afterSessionShown();
    }

    private void afterSessionShown() {
        if (s == null) return;
        Intent i = pendingIncoming;
        pendingIncoming = null;
        if (i != null) handleIncoming(i);
        ui.removeCallbacks(heldExpired);
        byte[] waiting = held.get(clock());
        if (waiting != null && s != null) {
            tab = TAB_FILES;
            showShell();
            openFileContainer(waiting, "Encrypted content received", FROM_SOUND);
        }
    }

    private void lock(String msg) {
        for (AlertDialog d : new ArrayList<>(openDialogs)) {
            try { d.dismiss(); } catch (Exception ignored) { }
        }
        openDialogs.clear();
        ui.removeCallbacks(idleLock);
        ui.removeCallbacks(autoLock);
        clearClipboardIfOurs();
        wipeSession();
        ui.removeCallbacks(heldExpired);
        long left = held.left(clock());
        if (left > 0) ui.postDelayed(heldExpired, left);      // and checked again when the app is unlocked
        store.clearShareDir();
        showGate();
        if (msg != null) toast(msg);
    }

    private void wipeSession() {
        fileSendMode = false;
        endChat();
        stopKeyReceive();
        clearFileResult();
        if (fileSending) audio.stopSending();
        clearSendItem();
        if (s != null && s.dbKey != null) Arrays.fill(s.dbKey, (byte) 0);
        s = null;
        inLockSetup = false;
        setupMode = 0;
        chatDraft = "";
        pasteDraft = "";
        pendingSave = null;
        afterSave = null;
    }

    private Session newSession(byte[] db) {
        Session n = new Session();
        n.dbKey = db;
        return n;
    }

    private void dismissDialogs() {
        for (AlertDialog d : new ArrayList<>(openDialogs)) {
            try { d.dismiss(); } catch (Exception ignored) { }
        }
        openDialogs.clear();
    }

    /** RESET APP: the app starts again as new. Nothing else exists to delete: no data is ever saved. */
    private void resetApp() {
        LinearLayout b = dialogBox();
        b.addView(tv("The app starts again as new and removes the app lock. SonarLink never saves messages, files or "
                + "passwords. Files you saved on the phone are not deleted.", 14, false, ink()));
        final EditText x = textField(b, "Type RESET", false);
        dialog("RESET APP", b, "Reset", () -> {
            if (!"RESET".equals(x.getText().toString().trim().toUpperCase(Locale.ROOT))) {
                toast("The confirmation is not correct.");
                return;
            }
            dismissDialogs();
            ui.removeCallbacks(idleLock);
            ui.removeCallbacks(autoLock);
            clearClipboardIfOurs();
            boolean ok = store.destroyAll() & quick.wipeAll();
            wipeSession();
            held.forget();
            store.clearShareDir();
            backAction = null;
            showGate();
            if (!ok) alert("Warning", "The reset is not complete. Reinstall the app.");
            else toast("The app was reset.");
        });
    }

    // ================================================================ shell

    private void showShell() {
        LinearLayout all = new LinearLayout(this);
        all.setOrientation(LinearLayout.VERTICAL);
        all.setBackgroundColor(paper());

        LinearLayout bar = new LinearLayout(this);
        bar.setGravity(Gravity.CENTER_VERTICAL);
        bar.setPadding(dp(18), dp(10), dp(10), dp(4));
        LinearLayout titles = new LinearLayout(this);
        titles.setOrientation(LinearLayout.VERTICAL);
        LinearLayout nameRow = new LinearLayout(this);
        nameRow.setOrientation(LinearLayout.HORIZONTAL);
        nameRow.setBaselineAligned(true);
        TextView appName = tv("SonarLink", 21, true, navy());
        nameRow.addView(appName);
        TextView ver = tv("  v" + VERSION, 12, false, muted());
        nameRow.addView(ver);
        fitTitle(nameRow, appName, ver);
        titles.addView(nameRow);
        titles.addView(tv("Air-gapped text and files", 12, false, muted()));
        bar.addView(titles, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        Button aboutB = headerButton("About");
        aboutB.setOnClickListener(v -> showAbout());
        LinearLayout.LayoutParams alp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        alp.setMargins(dp(6), 0, dp(6), 0);
        bar.addView(aboutB, alp);
        if (appLockOn()) {
            Button lockB = headerButton("Lock");
            lockB.setOnClickListener(v -> lock("Locked."));
            bar.addView(lockB);
        }
        all.addView(bar);

        LinearLayout tabs = new LinearLayout(this);
        tabs.setPadding(dp(10), dp(4), dp(10), dp(6));
        String[] names = {chatMode.isEmpty() ? "Chat" : "Chat ●", "File"};
        for (int i = 0; i < names.length; i++) {
            final int id = i;
            Button t = new Button(this);
            t.setText(names[i]);
            t.setAllCaps(false);
            t.setTextSize(13);
            t.setPadding(dp(2), 0, dp(2), 0);
            t.setMaxLines(1);
            t.setAutoSizeTextTypeUniformWithConfiguration(9, 13, 1, android.util.TypedValue.COMPLEX_UNIT_SP);
            t.setTextColor(i == tab ? Color.WHITE : navy());
            t.setBackground(round(i == tab ? accent() : Color.WHITE, 14, i == tab ? 0 : border()));
            t.setStateListAnimator(null);
            t.setOnClickListener(v -> switchTab(id));
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, dp(42), 1f);
            lp.setMargins(dp(3), 0, dp(3), 0);
            tabs.addView(t, lp);
        }
        all.addView(tabs);

        content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(18), dp(8), dp(18), dp(30));
        all.addView(scroll(content), new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        setContentView(all);
        render();
    }

    private void switchTab(int id) {
        captureFields();
        tab = id;
        showShell();
    }

    private void captureFields() {
        if (chatField != null) chatDraft = chatField.getText().toString();
    }

    private void render() {
        chatField = null;
        transcriptView = counterView = meterText = receiveView = null;
        meterBar = receiveMeter = null;
        sendButton = null;
        transcriptScroll = null;
        content.removeAllViews();
        if (tab == TAB_CHAT) renderChat();
        else renderFiles();
    }

    // ================================================================ microphone permission

    private static final int PERM_MIC = 102;
    private Runnable afterMic;

    /** Runs r once the microphone may be used (asks the permission the first time). */
    private void withMicrophone(Runnable r) {
        if (checkSelfPermission(Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED) {
            r.run();
            return;
        }
        afterMic = r;
        externalFlow = true;   // the permission dialog may pause the app
        requestPermissions(new String[]{Manifest.permission.RECORD_AUDIO}, PERM_MIC);
    }

    @Override
    public void onRequestPermissionsResult(int rc, String[] perms, int[] res) {
        super.onRequestPermissionsResult(rc, perms, res);
        if (rc != PERM_MIC) return;
        Runnable r = afterMic;
        afterMic = null;
        if (s == null) return;
        if (res.length > 0 && res[0] == PackageManager.PERMISSION_GRANTED) {
            if (r != null) r.run();
        } else {
            alert("Microphone not allowed", "SonarLink needs the microphone to receive messages and files. The sound is never recorded. "
                    + "Allow the microphone in the Android settings of the app.");
        }
    }

    private boolean audioActive() {
        return !chatMode.isEmpty() || keyReceiving;
    }

    private void audioStateChanged() {
        if (audioActive()) getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        else getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        ui.removeCallbacks(chatTick);
        if (audioActive()) ui.postDelayed(chatTick, 1000);
        armIdle();
    }

    // ================================================================ Chat

    private static final String[] MODE_TITLES = {"Chat not encrypted", "Chat with password"};

    private void renderChat() {
        if (chatMode.isEmpty()) renderChatSetup();
        else renderChatSession();
    }

    private void renderChatSetup() {
        header("Chat", "Exchange short messages over sound, with or without a password. Keep the devices about 1 meter apart, in "
                + "a quiet room.");
        if (keyReceiving) {
            content.addView(warning("A file is being received. Stop receiving to start a chat."));
        } else if (fileSending) {
            content.addView(warning("A file is being sent. Stop sending to start a chat."));
        }
        content.addView(label("Encryption"));
        final RadioGroup g = new RadioGroup(this);
        String[] labels = {"Not encrypted", "Password (AES)"};
        for (int i = 0; i < labels.length; i++) {
            RadioButton rb = new RadioButton(this);
            rb.setId(1000 + i);
            rb.setText(labels[i]);
            rb.setTextColor(ink());
            rb.setTextSize(15);
            g.addView(rb);
        }
        g.check(1000 + setupMode);
        content.addView(g);
        final LinearLayout opts = new LinearLayout(this);
        opts.setOrientation(LinearLayout.VERTICAL);
        content.addView(opts, lpMatch());
        g.setOnCheckedChangeListener((gr, id) -> { setupMode = id - 1000; renderChatOptions(opts); });
        renderChatOptions(opts);
    }

    private void renderChatOptions(LinearLayout opts) {
        opts.removeAllViews();
        if (setupMode == 0) {
            opts.addView(warning("Anyone who hears or records the sound can read the messages."));
            Button start = button("Start chat", true);
            start.setOnClickListener(v -> withMicrophone(() -> beginChat("open", null)));
            opts.addView(start, lpMatchTop(8));
            return;
        }
        opts.addView(note("Both people enter the same password. Share it through a secure channel, never over sound."));
        final EditText p1 = passwordChooser(opts, "Password");
        Button start = button("Start chat", true);
        start.setOnClickListener(v -> {
            char[] a = chars(p1);
            String problem = SonarCrypto.validatePassword(a);
            if (problem != null) {
                Arrays.fill(a, '\0');
                toast(problem);
                return;
            }
            p1.setText("");
            withMicrophone(() -> beginChat("aes", a));
        });
        opts.addView(start, lpMatchTop(8));
    }

    private void beginChat(String mode, char[] password) {
        if (s == null) return;
        if (keyReceiving || fileSending) {        // ending the chat would also stop the file
            if (password != null) Arrays.fill(password, '\0');
            if (keyReceiving) alert("A file is being received", "Stop receiving first.");
            else alert("A file is being sent", "Stop sending first.");
            return;
        }
        chatMode = mode;
        chatPassword = password;
        assembler = new SonarCrypto.ChatAssembler();
        transcript.clear();
        sendQueue.clear();
        recentSent.clear();
        sending = null;
        chatSent = chatReceived = 0;
        chatDraft = "";
        audio.startListening(chatListener);
        audioStateChanged();
        showShell();
        if (AudioEngine.speakerLow(this)) toast("The media volume is low. Raise it so the other device can hear.");
    }

    private void endChat() {
        if (chatMode.isEmpty()) return;
        audio.stopSending();
        audio.stopListening();
        chatMode = "";
        if (chatPassword != null) Arrays.fill(chatPassword, '\0');
        chatPassword = null;
        assembler = null;
        transcript.clear();
        sendQueue.clear();
        recentSent.clear();
        sending = null;
        chatDraft = "";
        audioStateChanged();
    }

    private void renderChatSession() {
        int m = "open".equals(chatMode) ? 0 : 1;
        LinearLayout top = row();
        top.addView(tv(MODE_TITLES[m], 20, true, navy()), weight());
        content.addView(top);
        if (m == 0) {
            content.addView(warning("Anyone who hears or records the sound can read these messages."));
        } else {
            content.addView(note("The messages are encrypted with your password."));
        }
        // listening meter
        LinearLayout meter = new LinearLayout(this);
        meter.setOrientation(LinearLayout.VERTICAL);
        meter.setBackground(round(Color.WHITE, 14, border()));
        meter.setPadding(dp(12), dp(8), dp(12), dp(8));
        meterText = tv(audio.isListening() ? "🎙 Listening" : "🎙 Microphone not active", 13, true, accent());
        meter.addView(meterText);
        meterBar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        meterBar.setMax(100);
        meter.addView(meterBar, lpMatch());
        LinearLayout.LayoutParams mlp = lpMatch();
        mlp.setMargins(0, dp(6), 0, dp(6));
        content.addView(meter, mlp);

        transcriptView = tv("", 14, false, ink());
        transcriptView.setTextIsSelectable(true);
        transcriptView.setPadding(dp(12), dp(10), dp(12), dp(10));
        transcriptView.setBackground(round(Color.WHITE, 14, border()));
        transcriptView.setMinHeight(dp(160));
        content.addView(transcriptView, lpMatch());
        renderTranscript();

        chatField = textField(content, "Message", true);
        chatField.setText(chatDraft);
        counterView = tv("", 12, false, muted());
        content.addView(counterView);
        chatField.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence a, int b, int c, int d) { }
            @Override public void onTextChanged(CharSequence a, int b, int c, int d) { }
            @Override public void afterTextChanged(Editable e) { updateCounter(); }
        });
        sendButton = button("Send", true);
        sendButton.setOnClickListener(v -> sendMessage());
        content.addView(sendButton, lpMatch());
        updateCounter();
        LinearLayout r = row();
        Button clearMessage = smallButton("Clear message");
        clearMessage.setOnClickListener(v -> { if (chatField != null) chatField.setText(""); });
        r.addView(clearMessage, weight());
        Button save = smallButton("Save conversation");
        save.setOnClickListener(v -> saveConversation());
        r.addView(save, weight());
        content.addView(r);
        Button end = button("End chat", false);
        end.setTextColor(danger());
        end.setOnClickListener(v -> { endChat(); showShell(); });
        content.addView(end, lpMatchTop(8));
        content.addView(note("End chat clears the conversation and the password. To keep the conversation, save it first."));
    }

    private void updateCounter() {
        if (counterView == null || chatField == null || chatMode.isEmpty()) return;
        int p = SonarCrypto.packetsNeeded(chatField.getText().toString(), chatMode);
        int limit = 3;
        if (p == 0) {
            counterView.setText("Up to " + limit + " packets per message. Each one takes about 9 seconds.");
            counterView.setTextColor(muted());
        } else if (p <= limit) {
            counterView.setText(p + " packet" + (p > 1 ? "s" : "") + ", about " + (p * 9) + " seconds");
            counterView.setTextColor(muted());
        } else {
            counterView.setText("The message is too long. It needs " + p + " packets and the limit is " + limit + ".");
            counterView.setTextColor(danger());
        }
        if (sendButton != null) sendButton.setEnabled(p > 0 && p <= limit);
    }

    private void sendMessage() {
        if (chatField == null || chatMode.isEmpty()) return;
        final String text = chatField.getText().toString().trim();
        if (text.isEmpty()) return;
        final String mode = chatMode;
        final char[] pw = chatPassword == null ? null : Arrays.copyOf(chatPassword, chatPassword.length);
        if ("open".equals(mode)) {
            try {
                List<String> chunks = SonarCrypto.openChunks(text);
                long now = System.currentTimeMillis();
                for (String c : chunks) recentSent.add(new Object[]{now, c.trim()});
                chatField.setText("");
                chatDraft = "";
                enqueue(null, chunks, "You", text);
            } catch (SonarCrypto.SonarException e) {
                toast(e.getMessage());
            }
            return;
        }
        chatField.setText("");
        chatDraft = "";
        final String currentMode = chatMode;
        // Argon2id (64 MiB): built off the main thread
        worker.submit(() -> {
            SonarCrypto.Built b = null;
            String err = null;
            try {
                b = SonarCrypto.aesMessage(text, pw);
            } catch (SonarCrypto.SonarException e) {
                err = e.getMessage();
            } catch (Exception e) {
                err = "It could not be encrypted.";
            } finally {
                if (pw != null) Arrays.fill(pw, '\0');
            }
            final SonarCrypto.Built fb = b;
            final String fe = err;
            ui.post(() -> {
                if (!currentMode.equals(chatMode)) return;
                if (fe != null) {
                    addLine("", "Message not sent. " + fe);
                    return;
                }
                enqueue(fb.id, fb.frames, "You", text);
            });
        });
    }

    private void enqueue(String id, List<String> frames, String who, String text) {
        if (id != null && assembler != null) assembler.ownIds.add(id);
        int index = transcript.size();
        addLine(who, text + (sending != null ? "   (waiting)" : "   (sending)"));
        sendQueue.add(new Object[]{index, who, text, frames});
        pump();
    }

    @SuppressWarnings("unchecked")
    private void pump() {
        if (sending != null || sendQueue.isEmpty() || chatMode.isEmpty()) return;
        sending = sendQueue.remove(0);
        final Object[] cur = sending;
        setLine((Integer) cur[0], (String) cur[1], cur[2] + "   (sending)");
        final String mode = chatMode;
        audio.send((List<String>) cur[3], err -> {
            if (!mode.equals(chatMode) || sending != cur) return;
            sending = null;
            if (err == null) {
                if ("You".equals(cur[1])) chatSent++;
                setLine((Integer) cur[0], (String) cur[1], cur[2] + "   (✓ sent)");
            } else {
                setLine((Integer) cur[0], (String) cur[1], cur[2] + "   (✗ not sent)");
            }
            pump();
        });
    }

    private boolean isOwnEcho(String text) {
        long now = System.currentTimeMillis();
        recentSent.removeIf(o -> now - (Long) o[0] > 60_000);
        for (int i = 0; i < recentSent.size(); i++) {
            if (text.equals(recentSent.get(i)[1])) {
                recentSent.remove(i);
                return true;
            }
        }
        return false;
    }

    private final AudioEngine.Listener chatListener = new AudioEngine.Listener() {
        @Override public void onFrame(String text) { handleChatFrame(text); }
        @Override public void onLevel(float level, boolean receiving) { showLevel(meterBar, meterText, level, receiving); }
        @Override public void onListenError(String message) { addLine("", message); }
    };

    private void showLevel(ProgressBar bar, TextView label, float level, boolean receiving) {
        if (bar != null) bar.setProgress((int) (level * 100));
        if (label != null) {
            label.setText(receiving ? "📡 Receiving a packet" : "🎙 Listening");
        }
    }

    void handleChatFrame(String text) {
        if (chatMode.isEmpty() || s == null) return;
        if (!text.startsWith("SL3|")) {
            // plain ggwave text: Waver app, SonarLink 2.0 open chat, or our own echo
            text = text.trim();
            if (text.isEmpty() || isOwnEcho(text)) return;
            chatReceived++;
            addLine("open".equals(chatMode) ? "Them" : "Them (not encrypted)", text);
            return;
        }
        SonarCrypto.ChatEvent ev = assembler.feed(text, System.currentTimeMillis());
        if (ev == null) return;
        if (ev.kind == 'O') {
            chatReceived++;
            addLine("open".equals(chatMode) ? "Them" : "Them (not encrypted)", ev.payload);
            return;
        }
        if (ev.kind == 'K' || ev.kind == 'R') {
            addLine("", "You received a message from an RSA chat of an earlier SonarLink. This version does not use keys.");
            return;
        }
        if (!"aes".equals(chatMode)) {
            addLine("", "You received an encrypted message. To read it, start a chat with the password.");
            return;
        }
        final byte[] blob;
        try {
            blob = SonarCrypto.b64(ev.payload);
        } catch (SonarCrypto.SonarException e) {
            addLine("", e.getMessage());
            return;
        }
        final String mode = chatMode;
        final char[] pw = chatPassword == null ? null : Arrays.copyOf(chatPassword, chatPassword.length);
        worker.submit(() -> {
            String line = null, err = null;
            try {
                line = SonarCrypto.aesOpen(blob, pw);
            } catch (SonarCrypto.SonarException e) {
                err = e.getMessage();
            } catch (Exception e) {
                err = "A damaged message was ignored.";
            } finally {
                if (pw != null) Arrays.fill(pw, '\0');
            }
            final String fl = line, fe = err;
            ui.post(() -> {
                if (!mode.equals(chatMode)) return;
                if (fe != null) {
                    addLine("", fe);
                } else {
                    chatReceived++;
                    addLine("Them", fl);
                }
            });
        });
    }

    private void addLine(String who, String text) {
        transcript.add(new String[]{new SimpleDateFormat("HH:mm:ss", Locale.ROOT).format(new Date()), who, text});
        renderTranscript();
    }

    private void setLine(int index, String who, String text) {
        if (index >= 0 && index < transcript.size()) {
            transcript.get(index)[1] = who;
            transcript.get(index)[2] = text;
            renderTranscript();
        }
    }

    private static String formatLine(String[] l) {
        return l[1].isEmpty() ? "[" + l[0] + "] " + l[2] : "[" + l[0] + "] " + l[1] + ": " + l[2];
    }

    private String transcriptText() {
        StringBuilder b = new StringBuilder();
        for (String[] l : transcript) b.append(b.length() == 0 ? "" : "\n").append(formatLine(l));
        return b.toString();
    }

    private void renderTranscript() {
        if (transcriptView == null) return;
        transcriptView.setText(transcript.isEmpty() ? "No messages yet." : transcriptText());
        transcriptView.setTextColor(transcript.isEmpty() ? muted() : ink());
    }

    private void saveConversation() {
        if (transcript.isEmpty()) {
            toast("The conversation is empty.");
            return;
        }
        String stamp = new SimpleDateFormat("yyyy-MM-dd_HH-mm-ss", Locale.ROOT).format(new Date());
        String header = "SonarLink Mobile " + VERSION + "\n" + MODE_TITLES["open".equals(chatMode) ? 0 : 1]
                + "\nSaved " + new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss", Locale.ROOT).format(new Date())
                + "\n============================================================\n";
        saveDocument((header + transcriptText() + "\n").getBytes(StandardCharsets.UTF_8),
                "chat_" + chatMode + "_" + stamp + ".txt", "text/plain");
    }

    // ================================================================ Files: receive by audio

    private void startReceive() {
        if (s == null || keyReceiving) return;
        if (!chatMode.isEmpty()) {
            alert("A chat is open", "End the chat first.");
            return;
        }
        keyReceiving = true;
        transfer = new SonarCrypto.TransferAssembler();
        receiveStatus = "Waiting for a transmission. On the other device, open File and then Send.";
        audio.startListening(keyListener);
        audioStateChanged();
        showShell();
    }

    private void stopKeyReceive() {
        if (!keyReceiving) return;
        keyReceiving = false;
        audio.stopListening();
        transfer = null;
        audioStateChanged();
    }

    private void setReceiveStatus(String t) {
        receiveStatus = t;
        if (receiveView != null) receiveView.setText(t);
    }

    private final AudioEngine.Listener keyListener = new AudioEngine.Listener() {
        @Override public void onFrame(String text) { handleKeyFrame(text); }
        @Override public void onLevel(float level, boolean receiving) { showLevel(receiveMeter, null, level, receiving); }
        @Override public void onListenError(String message) { setReceiveStatus(message); }
    };

    private void handleKeyFrame(String text) {
        if (!keyReceiving || transfer == null || s == null) return;
        handleFilesEvent(transfer.feed(text, System.currentTimeMillis()));
    }

    // ================================================================ Files (receive only)

    private static final class FileResult {
        String title;
        String name;
        byte[] data;
    }

    static final String CHAT_FILES_NOTE = "Files received in WhatsApp are in Android/media/com.whatsapp/WhatsApp/Media/"
            + "WhatsApp Documents, those received in Telegram are in Download/Telegram.";

    static final String WAV_DISCLAIMER = "Receive the WAV as a document. If it is converted, compressed or edited, the "
            + "hidden content is lost.";

    /** File tab: false = Receive (audio, Reveal WAV, received files, paste), true = Send by audio (0.3.9). */
    private boolean fileSendMode;

    private void renderFiles() {
        if (fileSending) fileSendMode = true;          // a transfer in progress stays on screen
        if (keyReceiving) fileSendMode = false;
        header("File", "Send or receive small files over sound, open encrypted files and reveal content hidden in a WAV.");
        LinearLayout pick = row();
        Button rcv = button("📥  Receive", !fileSendMode);
        Button snd = button("📤  Send", fileSendMode);
        rcv.setOnClickListener(v -> {
            if (!fileSendMode) return;
            if (fileSending) { toast("Stop sending first."); return; }
            fileSendMode = false;
            showShell();
        });
        snd.setOnClickListener(v -> {
            if (fileSendMode) return;
            if (keyReceiving) { toast("Stop receiving first."); return; }
            fileSendMode = true;
            showShell();
        });
        pick.addView(rcv, weight());
        pick.addView(snd, weight());
        content.addView(pick, lpMatchTop(4));
        if (fileSendMode) {
            renderSendCard();
            addClearAll();
            return;
        }
        if (fileResult != null) renderFileResult();
        if (keyReceiving) {
            LinearLayout rb = new LinearLayout(this);
            rb.setOrientation(LinearLayout.VERTICAL);
            rb.setBackground(round(soft(), 14, accent()));
            rb.setPadding(dp(12), dp(10), dp(12), dp(10));
            rb.addView(tv("🎙 Receiving over sound", 15, true, accent()));
            receiveMeter = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
            receiveMeter.setMax(100);
            rb.addView(receiveMeter, lpMatch());
            receiveView = tv(receiveStatus, 14, false, ink());
            rb.addView(receiveView);
            Button stop = smallButton("Stop receiving");
            stop.setOnClickListener(v -> { stopKeyReceive(); showShell(); });
            rb.addView(stop, lpMatchTop(6));
            content.addView(rb, lpMatchTop(8));
        } else {
            Button au = actionButton("🎙  Receive over sound", "Text files, key files and encrypted files");
            au.setOnClickListener(v -> withMicrophone(this::startReceive));
            content.addView(au, lpMatchTop(8));
        }
        Button wav = actionButton("🎵  Reveal WAV", "A message or a file hidden in a WAV by SonarLink on a computer");
        wav.setOnClickListener(v -> openDocument(RC_WAV_REVEAL, "*/*"));   // chats may lose the audio type
        content.addView(wav, lpMatchTop(6));
        content.addView(note(WAV_DISCLAIMER));
        Button fss = actionButton("🔐  Open a received file", "An .fss3 file or a WAV with hidden content");
        fss.setOnClickListener(v -> openDocument(RC_OPEN_FSS3, "*/*"));
        content.addView(fss, lpMatchTop(6));
        content.addView(note(CHAT_FILES_NOTE));

        LinearLayout pasteBox = new LinearLayout(this);
        pasteBox.setOrientation(LinearLayout.VERTICAL);
        pasteBox.setBackground(round(Color.WHITE, 16, border()));
        pasteBox.setPadding(dp(14), dp(12), dp(14), dp(12));
        pasteBox.addView(tv("📋  Paste a text", 16, true, navy()));
        pasteBox.addView(note("Paste an FSS3 message, SonarLink packets copied from another sound receiver, or the text of "
                + "QRVaultLink QR codes."));
        final EditText pasted = textField(pasteBox, "Paste the text here", true);
        pasted.setText(pasteDraft);
        pasted.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence a, int b, int c, int d) { }
            @Override public void onTextChanged(CharSequence a, int b, int c, int d) { }
            @Override public void afterTextChanged(Editable e) { pasteDraft = e.toString(); }
        });
        LinearLayout pr = row();
        Button pasteBtn = button("Paste", false);
        pasteBtn.setOnClickListener(v -> pasted.setText(clipboardText()));
        Button pasteClear = button("Clear", false);
        pasteClear.setOnClickListener(v -> pasted.setText(""));
        Button openBtn = button("Open", true);
        openBtn.setOnClickListener(v -> {
            String t = pasted.getText().toString();
            if (t.trim().isEmpty()) { toast("Paste a text first."); return; }
            routeText(t);
        });
        pr.addView(pasteBtn, weight());
        pr.addView(pasteClear, weight());
        pr.addView(openBtn, weight());
        pasteBox.addView(pr, lpMatchTop(6));
        content.addView(pasteBox, lpMatchTop(10));
        addClearAll();
    }

    /** Text in "Paste a text": kept when the page is drawn again and when it could not be opened. */
    private String pasteDraft = "";

    /** Last button of File, in full width and with what it clears below, as in FSS3 Mobile. A reception in
     *  progress goes on. */
    private void addClearAll() {
        Button all = button("Clear all", false);
        all.setOnClickListener(v -> {
            if (fileSending) { toast("Stop sending first."); return; }
            pasteDraft = "";
            clearFileResult();
            clearSendItem();
            showShell();
            toast("Page cleared.");
        });
        content.addView(all, lpMatchTop(14));
        content.addView(note("Clears the file, the pasted text, the password and the received content on this page. Saved "
                + "files are not deleted."));
    }

    private String clipboardText() {
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm != null && cm.hasPrimaryClip() && cm.getPrimaryClip().getItemCount() > 0) {
            CharSequence t = cm.getPrimaryClip().getItemAt(0).coerceToText(this);
            return t == null ? "" : t.toString();
        }
        return "";
    }

    // ---------------------------------------------------------------- Files → Send
    // Text files (.txt, up to 1 KB) and key files (.pem, .fss3pub, .fss3key, up to 4 KB), sent as ordinary
    // files. Same payloads and packets as SonarLink desktop File → Send; encrypted files are FSS3
    // password containers that File Secure Suite 3 opens too.

    private static final class SendItem {
        String name;        // name sent with the file (desktop transfer_name rules)
        byte[] data;        // file content
    }

    private SendItem sendItem;
    private int sendMode;              // 0 not encrypted, 1 password
    private List<String> sendFrames;   // built once: sending again re-uses the very same packets
    private String sendFramesLabel;
    private boolean fileSending;

    private void clearSendItem() {
        if (sendItem != null && sendItem.data != null) Arrays.fill(sendItem.data, (byte) 0);
        sendItem = null;
        sendFrames = null;
        sendMode = 0;
    }

    private void renderSendCard() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setBackground(round(Color.WHITE, 16, border()));
        box.setPadding(dp(14), dp(12), dp(14), dp(10));
        box.addView(tv("🔊  Send over sound", 17, true, navy()));
        if (sendItem == null) {
            box.addView(tv("• Text file (.txt) up to 1 KB\n"
                    + "• Key file (.pem, .fss3pub, .fss3key) up to 4 KB\n"
                    + "• File already encrypted with a password (.fss3) up to 4.4 KB", 14, false, muted()));
            Button file = button("📄  Choose a file…", true);
            file.setOnClickListener(v -> openDocument(RC_SEND_FILE, "*/*"));
            box.addView(file, lpMatchTop(8));
            content.addView(box, lpMatchTop(10));
            return;
        }
        final SendItem it = sendItem;
        box.addView(tv("📄 " + it.name + "  (" + it.data.length + " bytes)",
                15, true, ink()));
        if (SonarCrypto.isReadyFss3(it.name) && !fileSending) {
            box.addView(note("This file is already encrypted and opens with its own password."));
            int sec = AudioEngine.estimateSeconds(SonarCrypto.estimateFrames(it.data.length));
            box.addView(tv((SonarCrypto.estimateFrames(it.data.length).size() - 2) + " data packets, about "
                    + (sec / 60) + " min " + (sec % 60) + " s.", 14, false, muted()));
            Button go = button("Send", true);
            go.setOnClickListener(v -> {
                if (busyAudio()) return;
                try {
                    sendFrames = buildSendFrames(it, 0, null);
                    sendFramesLabel = "already encrypted";
                    startFileSend();
                } catch (Exception e) {
                    error(e);
                }
            });
            box.addView(go, lpMatchTop(8));
            Button clear = smallButton("Clear");
            clear.setOnClickListener(v -> { clearSendItem(); showShell(); });
            box.addView(clear, lpMatchTop(8));
            content.addView(box, lpMatchTop(10));
            return;
        }
        if (SonarCrypto.containsPrivateKey(it.data) || it.name.toLowerCase(Locale.ROOT).endsWith(".fss3key")) {
            box.addView(tv("This is a private key with its own password. Send it only if necessary and never share its password over "
                    + "sound.", 14, false, muted()));
        }
        if (fileSending) {
            box.addView(note("Sending. Keep the phone close to the other device."));
            Button stop = button("Stop sending", false);
            stop.setOnClickListener(v -> audio.stopSending());
            box.addView(stop, lpMatchTop(8));
            content.addView(box, lpMatchTop(10));
            return;
        }
        if (sendFrames != null) {
            box.addView(tv("✓ Ready, " + sendFramesLabel + ". " + (sendFrames.size() - 2) + " data packets. If some packets were lost, "
                    + "send the file again. The receiver keeps those already received.", 14, false, accent()));
            Button again = button("Send", true);
            again.setOnClickListener(v -> startFileSend());
            box.addView(again, lpMatchTop(8));
            Button change = smallButton("Change encryption");
            change.setOnClickListener(v -> { sendFrames = null; showShell(); });
            box.addView(change, lpMatchTop(6));
        } else {
            box.addView(label("Encryption"));
            final RadioGroup g = new RadioGroup(this);
            String[] labels = {"Not encrypted", "Password (AES)"};
            for (int i = 0; i < labels.length; i++) {
                RadioButton rb = new RadioButton(this);
                rb.setId(2000 + i);
                rb.setText(labels[i]);
                rb.setTextColor(ink());
                rb.setTextSize(15);
                g.addView(rb);
            }
            if (sendMode >= labels.length) sendMode = 0;
            g.check(2000 + sendMode);
            box.addView(g);
            final LinearLayout opts = new LinearLayout(this);
            opts.setOrientation(LinearLayout.VERTICAL);
            box.addView(opts, lpMatch());
            g.setOnCheckedChangeListener((gr, id) -> { sendMode = id - 2000; renderSendOptions(opts, it); });
            renderSendOptions(opts, it);
        }
        Button clear = smallButton("Clear");
        clear.setOnClickListener(v -> { clearSendItem(); showShell(); });
        box.addView(clear, lpMatchTop(8));
        content.addView(box, lpMatchTop(10));
    }

    @SuppressWarnings("unchecked")
    private void renderSendOptions(LinearLayout opts, final SendItem it) {
        opts.removeAllViews();
        EditText[] pw = null;
        if (sendMode == 0) {
            opts.addView(warning("Anyone who hears or records the sound can read the file."));
        } else {
            opts.addView(note("Share the password through a secure channel, never over sound. If you lose it, the content cannot be "
                    + "recovered."));
            pw = passwordChoice(opts, "Password", false);
        }
        final EditText[] fpwf = pw;
        int payload = sendPayloadSize(it, sendMode);
        List<String> est = SonarCrypto.estimateFrames(payload);
        int packets = est.size() - 2;
        int sec = AudioEngine.estimateSeconds(est);
        opts.addView(tv(packets + " data packets, about " + (sec / 60) + " min " + (sec % 60) + " s.",
                14, false, muted()));
        Button go = button("Send", true);
        go.setOnClickListener(v -> {
            if (busyAudio()) return;
            final int mode = sendMode;
            char[] password = null;
            if (mode == 1) {
                char[] a = chars(fpwf[0]);
                String problem = SonarCrypto.validatePassword(a);
                if (problem != null) {
                    Arrays.fill(a, '\0');
                    toast(problem);
                    return;
                }
                password = a;
                fpwf[0].setText("");
            }
            final char[] fpw = password;
            runBusy(mode == 1 ? "Encrypting" : "Preparing", () -> {
                try {
                    return buildSendFrames(it, mode, fpw);
                } finally {
                    if (fpw != null) Arrays.fill(fpw, '\0');
                }
            }, r -> {
                if (sendItem != it) return;
                sendFrames = (List<String>) r;
                sendFramesLabel = mode == 0 ? "not encrypted" : "with a password";
                startFileSend();
            }, this::error);
        });
        opts.addView(go, lpMatchTop(8));
    }

    /** Payload size before Base64, as desktop _payload_size(). */
    private static int sendPayloadSize(SendItem it, int mode) {
        int size = it.name.getBytes(StandardCharsets.UTF_8).length + 1 + it.data.length;
        return mode == 1 ? size + SonarCrypto.FSS3_OVERHEAD : size;
    }

    private static List<String> buildSendFrames(SendItem it, int mode, char[] password) throws Exception {
        if (SonarCrypto.isReadyFss3(it.name)) {
            return SonarCrypto.buildTransfer(SonarCrypto.TYPE_FSS3, SonarCrypto.readyFss3(it.data));
        }
        if (SonarCrypto.unprotectedPrivateKey(it.data)) {
            throw new SonarCrypto.SonarException("This private key has no password of its own. Protect it with a password in File Secure "
                    + "Suite, then try again.");
        }
        byte[] payload = Fss3.packFile(it.name, it.data);
        try {
            if (mode == 0) return SonarCrypto.buildTransfer(SonarCrypto.TYPE_TEXT_FILE, payload);
            return SonarCrypto.buildTransfer(SonarCrypto.TYPE_FSS3,
                    Fss3.encryptWithPassword(payload, Fss3.CONTENT_FILE, new String(password)));
        } finally {
            Arrays.fill(payload, (byte) 0);
        }
    }

    private boolean busyAudio() {
        if (!chatMode.isEmpty() || keyReceiving || audio.isSending()) {
            toast(!chatMode.isEmpty() ? "End the chat first." : keyReceiving ? "Stop receiving first." : "Stop sending first.");
            return true;
        }
        return false;
    }

    private void startFileSend() {
        final List<String> ff = sendFrames;
        if (ff == null || busyAudio()) return;
        fileSending = true;
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        armIdle();
        showShell();
        audio.send(ff, err -> {
            fileSending = false;
            if (!audioActive()) getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
            if (s == null) return;
            if (tab == TAB_FILES) showShell();
            if (err == null) toast("File sent.");
            else if (!"stopped".equals(err)) alert("File not sent", "The file was not sent because " + err + ".");
        });
    }

    private void loadFileToSend(final Uri u) {
        final String rawName = uriName(u);
        final long size = uriSize(u);
        runBusy("Reading", () -> {
            byte[] head;
            try (InputStream in = open(u)) {
                head = readHead(in, 64 * 1024);   // enough to recognize a private key in any file
            }
            return head;
        }, r -> {
            byte[] head = (byte[]) r;
            try {
                if (fileSending) throw new SonarCrypto.SonarException("A file is being sent. Stop sending first.");
                String name = SonarCrypto.transferName(rawName);
                long real = head.length > 64 * 1024 ? Math.max(size, head.length) : head.length;
                SonarCrypto.checkSendFile(name, head, real);
                SendItem it = new SendItem();
                it.name = name;
                it.data = head;
                clearSendItem();
                sendItem = it;
                fileSendMode = true;
                showShell();
            } catch (Exception e) {
                Arrays.fill(head, (byte) 0);
                error(e);
            }
        }, this::error);
    }

    /** Up to max bytes; a longer file reports max + 1 bytes (the size check then refuses it). */
    private static byte[] readHead(InputStream in, int max) throws java.io.IOException {
        java.io.ByteArrayOutputStream o = new java.io.ByteArrayOutputStream();
        byte[] b = new byte[8192];
        int n;
        while ((n = in.read(b)) > 0) {
            int room = max + 1 - o.size();
            o.write(b, 0, Math.min(n, room));
            if (o.size() > max) break;
        }
        return o.toByteArray();
    }

    private void renderFileResult() {
        final FileResult fr = fileResult;
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setBackground(round(Color.WHITE, 16, border()));
        box.setPadding(dp(16), dp(12), dp(16), dp(12));
        box.addView(tv(fr.title, 17, true, navy()));
        box.addView(tv("📄 " + fr.name + "  (" + humanSize(fr.data.length) + ")", 15, true, ink()));
        {
            String text = textPreview(fr);
            if (text != null) box.addView(output(text), lpMatchTop(8));
            LinearLayout r = row();
            Button save = button("Save…", true);
            save.setOnClickListener(v -> saveDocument(fr.data.clone(), fr.name, mimeFor(fr.name)));
            Button share = button("Share…", false);
            share.setOnClickListener(v -> shareFile(fr));
            r.addView(save, weight());
            r.addView(share, weight());
            box.addView(r, lpMatchTop(8));
            if (text != null) {
                Button copy = smallButton("Copy text");
                copy.setOnClickListener(v -> copyToClipboard(text, true));
                box.addView(copy, lpMatchTop(6));
            }
        }
        Button clear = smallButton("Clear");
        clear.setOnClickListener(v -> { clearFileResult(); showShell(); });
        box.addView(clear, lpMatchTop(8));
        content.addView(box, lpMatchTop(10));
    }

    /** The content as text, for small UTF-8 text files; null otherwise. */
    private static String textPreview(FileResult fr) {
        if (fr.data.length > 64 * 1024) return null;
        String n = fr.name.toLowerCase(Locale.ROOT);
        if (!(n.endsWith(".txt") || n.endsWith(".md") || n.endsWith(".csv") || n.endsWith(".pem")
                || n.endsWith(".fss3pub"))) return null;
        try {
            return utf8Strict(fr.data);
        } catch (Exception e) {
            return null;
        }
    }

    private static String humanSize(long n) {
        if (n >= 1024 * 1024) return String.format(Locale.ROOT, "%.1f MB", n / 1048576.0);
        if (n >= 1024) return String.format(Locale.ROOT, "%.1f KB", n / 1024.0);
        return n + " bytes";
    }

    static String mimeFor(String name) {
        String n = name.toLowerCase(Locale.ROOT);
        if (n.endsWith(".txt") || n.endsWith(".md")) return "text/plain";
        if (n.endsWith(".csv")) return "text/csv";
        if (n.endsWith(".pdf")) return "application/pdf";
        if (n.endsWith(".png")) return "image/png";
        if (n.endsWith(".jpg") || n.endsWith(".jpeg")) return "image/jpeg";
        if (n.endsWith(".pem")) return "application/x-pem-file";
        if (n.endsWith(".zip")) return "application/zip";
        if (n.endsWith(".docx")) return "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
        if (n.endsWith(".xlsx")) return "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
        return "application/octet-stream";
    }

    private void clearFileResult() {
        if (fileResult != null && fileResult.data != null) Arrays.fill(fileResult.data, (byte) 0);
        fileResult = null;
    }

    private void showFileResult(String title, String name, byte[] data) {
        clearFileResult();
        FileResult fr = new FileResult();
        fr.title = title;
        fr.name = Fss3.safeFileName(name == null || name.isEmpty() ? "received.txt" : name);
        fr.data = data;
        fileResult = fr;
        fileSendMode = false;
        tab = TAB_FILES;
        showShell();
    }

    private void shareFile(final FileResult fr) {
        runBusy("Preparing", () -> {
            File f = new File(store.shareDir(), fr.name);
            try (java.io.FileOutputStream o = new java.io.FileOutputStream(f)) {
                o.write(fr.data);
            }
            return f;
        }, r -> {
            Uri u = ShareProvider.uriFor((File) r);
            Intent i = new Intent(Intent.ACTION_SEND);
            i.setType(mimeFor(fr.name));
            i.putExtra(Intent.EXTRA_STREAM, u);
            i.setClipData(ClipData.newRawUri("", u));
            i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            externalFlow = true;
            startActivity(Intent.createChooser(i, "Share the file"));
        }, this::error);
    }

    /** The same list as the desktop. */
    private static final String[] EXECUTABLE_EXTS = {".exe", ".com", ".scr", ".pif", ".cpl", ".msi", ".msix", ".msp", ".dll",
            ".ocx", ".sys", ".drv", ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta",
            ".reg", ".lnk", ".url", ".scf", ".sh", ".bash", ".command", ".app", ".bin", ".run", ".elf", ".apk", ".jar",
            ".deb", ".rpm", ".py", ".pyc", ".pyw", ".pl", ".rb", ".php"};

    /** Programs and scripts are never extracted, as on the desktop. */
    private static void ensureNotExecutable(String name, byte[] data) throws Fss3.FssException {
        String n = name == null ? "" : name.toLowerCase(Locale.ROOT);
        boolean bad = data.length >= 2 && ((data[0] == 'M' && data[1] == 'Z') || (data[0] == '#' && data[1] == '!'));
        if (data.length >= 4) {
            int m = ((data[0] & 0xff) << 24) | ((data[1] & 0xff) << 16) | ((data[2] & 0xff) << 8) | (data[3] & 0xff);
            bad |= m == 0x7f454c46 || m == 0xcafebabe || m == 0xfeedface || m == 0xfeedfacf
                    || m == 0xcefaedfe || m == 0xcffaedfe;
        }
        for (String e : EXECUTABLE_EXTS) bad |= n.endsWith(e);
        if (bad) throw new Fss3.FssException("Programs and scripts are not accepted for security reasons.");
    }

    private void handleFilesEvent(SonarCrypto.TransferEvent e) {
        switch (e.what) {
            case SonarCrypto.TransferEvent.HEADER:
                String what = SonarCrypto.TYPE_FSS3.equals(e.type) ? "An encrypted file" : "A file";
                setReceiveStatus(what + " is arriving. " + e.count + " packets" + (e.resumed > 0
                        ? ", " + e.resumed + " already received in an earlier attempt" : "") + ".");
                break;
            case SonarCrypto.TransferEvent.DATA:
                setReceiveStatus("Received " + e.received + " of " + e.count + " packets.");
                armIdle();          // packets arriving: a long transfer does not lock
                break;
            case SonarCrypto.TransferEvent.ERROR:
                setReceiveStatus(e.message);
                break;
            case SonarCrypto.TransferEvent.DONE:
                final byte[] payload = e.payload;
                final String type = e.type;
                stopKeyReceive();
                try {
                    if (SonarCrypto.TYPE_FSS3.equals(type)) {
                        showShell();
                        held.hold(payload, clock());
                        openFileContainer(payload, "Encrypted content received", FROM_SOUND);
                    } else {
                        Object[] f = Fss3.unpackFile(payload);
                        receivedPlain((String) f[0], (byte[]) f[1], "File received, not encrypted");
                    }
                } catch (Exception x) {
                    showShell();
                    error(x);
                }
                break;
            default:
                break;
        }
    }

    /** A file in the clear (received or decrypted). A private key without its own password is not kept. */
    private void receivedPlain(String name, byte[] data, String title) throws Fss3.FssException {
        if (SonarCrypto.unprotectedPrivateKey(data)) {
            throw new Fss3.FssException("This private key has no password of its own. It was not kept. Ask the sender to "
                    + "protect it with a password in File Secure Suite.");
        }
        ensureNotExecutable(name, data);
        showFileResult(title, name, data);
    }

    /** Where encrypted content comes from. Only what arrives over sound exists nowhere else. */
    private static final int FROM_SOUND = 0, FROM_OTHER = 1, FROM_FILE = 2;

    /** An FSS3 password container (received over sound, hidden in a WAV, pasted or opened as a file). */
    private void openFileContainer(byte[] container, String title, int from) {
        openFileContainer(container, title, from, new boolean[1]);
    }

    /** kept[0] becomes true when the content was saved as .fss3 or copied as text. */
    private void openFileContainer(final byte[] container, final String title, final int from, final boolean[] kept) {
        if (s == null) return;
        if (container.length >= 4 && container[0] == 'F' && container[1] == 'S' && container[2] == 'S'
                && container[3] == '2') {
            alert("Earlier format", "This content uses the FSS2 format. Open it in File Secure Suite 3 on a computer.");
            if (from == FROM_SOUND) held.forget();
            return;
        }
        if (!Fss3.looksLikeFss3(container)) {
            alert("Cannot open the content", "This file does not contain FSS3 content that SonarLink can open.");
            if (from == FROM_SOUND) held.forget();
            return;
        }
        final AlertDialog[] shown = new AlertDialog[1];
        final Runnable isKept = () -> {              // saved or copied: nothing is lost any more
            kept[0] = true;
            if (from != FROM_SOUND) return;
            held.forget();
            if (shown[0] != null && shown[0].isShowing()) shown[0].getButton(AlertDialog.BUTTON_NEGATIVE).setText("Close");
        };
        LinearLayout b = dialogBox();
        b.addView(tv(title + ". Enter the password to open it.", 14, false, muted()));
        final EditText pw = passwordField(b, "Password");
        showToggle(b, pw);
        if (from != FROM_FILE) {                 // a file is already saved
            boolean canCopy = container.length <= MAX_COPY;      // a WAV can hide up to 2 MB
            b.addView(tv(canCopy ? "To open it later, save or copy it. It stays encrypted."
                    : "To open it later, save it as an .fss3 file. It stays encrypted.", 13, false, muted()), lpMatchTop(10));
            final Button save = smallButton("Save as .fss3");
            save.setOnClickListener(v -> {
                saveDocument(container.clone(), containerFileName(container), "application/octet-stream");
                afterSave = () -> {
                    isKept.run();
                    save.setText("Saved as .fss3");
                };
            });
            b.addView(save, lpMatchTop(6));
            final Button copy = smallButton("Copy as FSS3 text");
            copy.setOnClickListener(v -> {
                copyToClipboard(Fss3.toArmor(container), false);
                isKept.run();
            });
            if (canCopy) b.addView(copy, lpMatchTop(6));
        }
        final AlertDialog d = dialogKeepOpen("Enter the password", b, "Open", () -> {
            final char[] a = chars(pw);
            if (a.length == 0) {
                toast("Enter the password.");
                return false;
            }
            pw.setText("");
            runBusy("Decrypting", () -> {
                try {
                    return Fss3.decrypt(container, new String(a));
                } finally {
                    Arrays.fill(a, '\0');
                }
            }, r -> {
                if (from == FROM_SOUND) held.forget();
                containerOpened((Object[]) r);
            }, x -> {
                if (x instanceof Fss3.WrongSecret) {
                    toast("Wrong password. Try again.");
                    openFileContainer(container, title, from, kept);      // ask again: the data is kept
                } else {
                    if (from == FROM_SOUND) {
                        if (x instanceof Fss3.Damaged) held.forget();
                        else openFileContainer(container, title, from, kept);   // not for this app: it can still be saved
                    }
                    error(x);
                }
            });
            return true;
        });
        if (from == FROM_SOUND) {
            shown[0] = d;
            d.setCancelable(false);              // the Back key must not lose a transmission of minutes
            Button leave = d.getButton(AlertDialog.BUTTON_NEGATIVE);
            leave.setText(kept[0] ? "Close" : "Discard");
            leave.setOnClickListener(v -> {
                if (kept[0]) d.dismiss();
                else confirmDiscard(d);
            });
        }
    }

    private void confirmDiscard(final AlertDialog content) {
        track(new AlertDialog.Builder(this).setTitle("Discard the content?")
                .setMessage("The received content was not saved. If you discard it, the sender must send it again.")
                .setNegativeButton("Go back", null)
                .setPositiveButton("Discard", (x, w) -> {
                    held.forget();
                    content.dismiss();
                })
                .show());
    }

    /** The same name as SonarLink on a computer: received_1A2B3C4D_2026-12-24_10-30-00.fss3 */
    private static String containerFileName(byte[] container) {
        String id;
        try {
            id = SonarCrypto.sha256Hex(container).substring(0, 8).toUpperCase(Locale.ROOT);
        } catch (Exception e) {
            id = "content";
        }
        return "received_" + id + "_" + new SimpleDateFormat("yyyy-MM-dd_HH-mm-ss", Locale.ROOT).format(new Date()) + ".fss3";
    }

    private void containerOpened(Object[] d) {
        byte[] data = (byte[]) d[1];
        int type = (Integer) d[0];
        try {
            if (type == Fss3.CONTENT_FILE) {
                Object[] f = Fss3.unpackFile(data);
                receivedPlain((String) f[0], (byte[]) f[1], "Content decrypted");
            } else if (type == Fss3.CONTENT_TEXT) {
                receivedPlain("text.txt", data.clone(), "Content decrypted");
            } else {
                alert("Cannot open the content", "This is a key or a message with attached files. Open it in File Secure Suite 3.");
            }
        } catch (Exception e) {
            showShell();
            error(e);
        } finally {
            Arrays.fill(data, (byte) 0);
        }
    }

    /** Reveal WAV: the hidden FSS3 container is opened with the password. */
    private void revealWav(final Uri u) {
        runBusy("Looking for hidden content", () -> {
            long known = uriSize(u);
            if (known > WavStego.MAX_FILE) throw new Fss3.FssException("This WAV file is too large. The limit is 400 MB.");
            try (InputStream in = open(u)) {
                return WavStego.reveal(new java.io.BufferedInputStream(in, 64 * 1024));
            } catch (WavStego.StegoException e) {
                throw new Fss3.FssException(e.getMessage());
            }
        }, r -> {
            byte[] blob = (byte[]) r;
            tab = TAB_FILES;
            showShell();
            openFileContainer(blob, "Hidden content found", FROM_OTHER);
        }, e -> {
            tab = TAB_FILES;
            showShell();
            alert("Reveal WAV", e instanceof Fss3.FssException ? e.getMessage() : "The file could not be read.");
        });
    }


    /** In About, when unlocked: lock delay (as FSS3 Mobile's "Security lock"). */
    private void aboutSecurity(LinearLayout box) {
        box.addView(tv("Security lock", 17, true, navy()));
        box.addView(tv("The app opens only with your fingerprint, face or phone PIN. It locks after this time without "
                + "activity or after you leave it.", 13, false, muted()));
        final Spinner delay = new Spinner(this);
        ArrayAdapter<String> da = new ArrayAdapter<>(this, android.R.layout.simple_spinner_item, QuickUnlock.LOCK_LABELS);
        da.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        delay.setAdapter(da);
        int cur = 0;
        for (int i = 0; i < QuickUnlock.LOCK_DELAYS.length; i++) if (QuickUnlock.LOCK_DELAYS[i] == quick.lockDelay()) cur = i;
        delay.setSelection(cur);
        delay.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override public void onItemSelected(AdapterView<?> p, View v, int pos, long id) { quick.setLockDelay(QuickUnlock.LOCK_DELAYS[pos]); }
            @Override public void onNothingSelected(AdapterView<?> p) { }
        });
        LinearLayout spBox = new LinearLayout(this);
        spBox.setBackground(round(Color.WHITE, 12, border()));
        spBox.setPadding(dp(6), dp(2), dp(6), dp(2));
        spBox.addView(delay, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(48)));
        box.addView(spBox, lpMatch());
        box.addView(tv("While the app is on the screen, it does not lock during a chat or a transfer. If you leave the app, it "
                + "locks after the chosen time. While you choose a file, it waits at least 3 minutes. When it locks, it "
                + "clears its content. Files you saved are not deleted.\n"
                + "Encrypted content received over sound and not yet saved stays in memory for 10 minutes, also when "
                + "the app is locked. Then it is cleared.", 13, false, muted()));
        box.addView(space(14));
    }


    // ================================================================ incoming shares

    private void handleIncoming(Intent i) {
        if (i == null || s == null) return;
        String action = i.getAction();
        if (Intent.ACTION_VIEW.equals(action) && i.getData() != null) {
            loadIncomingFile(i.getData());
            return;
        }
        if (!Intent.ACTION_SEND.equals(action)) return;
        String text = i.getStringExtra(Intent.EXTRA_TEXT);
        final Uri stream = i.getParcelableExtra(Intent.EXTRA_STREAM);
        if (stream != null) {
            loadIncomingFile(stream);
        } else if (text != null && !text.trim().isEmpty()) {
            routeText(text);
        }
    }

    /** A shared or opened file: a WAV goes to Reveal WAV, an FSS3 file is opened with its password,
     *  a text or key file is offered for sending by audio. */
    private void loadIncomingFile(final Uri u) {
        final String name = uriName(u);
        // The content decides, not the name: a chat may rename a WAV sent as a document.
        runBusy("Reading", () -> isWav(head(u)), r -> {
            String lower = name == null ? "" : name.toLowerCase(Locale.ROOT);
            if ((Boolean) r || lower.endsWith(".wav")) {
                revealWav(u);
            } else {
                runBusy("Reading", () -> prepareBytes(readUriBytes(u)), b -> routeBytes((Object[]) b, name), this::error);
            }
        }, this::error);
    }

    /** The first bytes of a file, to recognize it by its content. */
    private byte[] head(Uri u) {
        try (InputStream in = open(u)) {
            byte[] b = new byte[12];
            int n = 0, r;
            while (n < b.length && (r = in.read(b, n, b.length - n)) > 0) n += r;
            return Arrays.copyOf(b, n);
        } catch (Exception e) {
            return new byte[0];
        }
    }

    static boolean isWav(byte[] h) {
        return h.length >= 12 && h[0] == 'R' && h[1] == 'I' && h[2] == 'F' && h[3] == 'F'
                && h[8] == 'W' && h[9] == 'A' && h[10] == 'V' && h[11] == 'E';
    }

    /** Off the screen thread (up to 33 MB): {"c", container} for an FSS3/FSS2 file or armored text,
     *  {"t", text} for SonarLink packets or QR texts, {"f", bytes} for anything else. */
    static Object[] prepareBytes(byte[] b) throws Exception {
        if (Fss3.looksLikeFss3(b) || (b.length >= 4 && b[0] == 'F' && b[1] == 'S' && b[2] == 'S' && b[3] == '2')) {
            byte[] c = b;
            if (!(b.length >= 4 && b[0] == 'F' && b[1] == 'S' && b[2] == 'S')) {
                c = Fss3.fromText(new String(b, StandardCharsets.UTF_8));
            }
            return new Object[]{"c", c};
        }
        if (b.length <= Eco.MAX_TEXT) {
            String t = new String(b, StandardCharsets.UTF_8);
            boolean eco;
            try {
                eco = Eco.parse(t) != null;
            } catch (Eco.EcoException e) {
                eco = true;                           // routeText explains what is wrong
            }
            if (eco) return new Object[]{"t", t};
        }
        return new Object[]{"f", b};
    }

    private void routeBytes(Object[] prepared, String name) {
        tab = TAB_FILES;
        String kind = (String) prepared[0];
        if ("c".equals(kind)) {
            showShell();
            openFileContainer((byte[]) prepared[1], "Encrypted file", FROM_FILE);
            return;
        }
        if ("t".equals(kind)) {
            routeText((String) prepared[1]);
            return;
        }
        byte[] b = (byte[]) prepared[1];
        if (fileSending) {                       // the file on screen is the one being sent
            toast("Stop sending first.");
            return;
        }
        try {
            String n = SonarCrypto.transferName(name);
            SonarCrypto.checkSendFile(n, b, b.length);
            SendItem it = new SendItem();
            it.name = n;
            it.data = b;
            clearSendItem();
            sendItem = it;
            fileSendMode = true;
            showShell();
            toast("Ready to send over sound.");
        } catch (Exception e) {
            showShell();
            alert("Cannot open the content", e.getMessage());
        }
    }

    /** Shared text: an FSS3 encrypted block is opened with its password. */
    private void routeText(String t) {
        tab = TAB_FILES;
        showShell();
        try {
            Eco.Result eco = Eco.parse(t);          // SonarLink packets, or the text of QRVaultLink QR codes
            if (eco != null) {
                if (eco.container != null) {
                    pasteDraft = "";
                    openFileContainer(eco.container, "Encrypted content from " + eco.source, FROM_OTHER);
                } else {
                    receivedPlain(eco.file ? eco.name : "text.txt", eco.plain, "Content not encrypted from " + eco.source);
                    pasteDraft = "";
                    showShell();
                }
                return;
            }
        } catch (Eco.EcoException e) {
            alert("Cannot open the text", e.getMessage());
            return;
        } catch (Fss3.FssException e) {
            error(e);
            return;
        }
        if (t.contains(Fss3.MSG_BEGIN) || t.trim().startsWith("RlNTMw")) {
            try {
                byte[] c = Fss3.fromText(t);
                pasteDraft = "";
                openFileContainer(c, "Encrypted content", FROM_OTHER);
                return;
            } catch (Exception e) {
                error(e);
                return;
            }
        }
        alert("Cannot open the text", "It does not contain an FSS3 message, SonarLink packets or the text of a "
                + "QRVaultLink QR code.");
    }

    private String uriName(Uri u) {
        try (android.database.Cursor c = getContentResolver().query(u,
                new String[]{android.provider.OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (c != null && c.moveToFirst() && !c.isNull(0)) return c.getString(0);
        } catch (Exception ignored) {
            // fall through
        }
        String p = u.getLastPathSegment();
        return p == null ? "file" : p;
    }

    private long uriSize(Uri u) {
        try (android.database.Cursor c = getContentResolver().query(u,
                new String[]{android.provider.OpenableColumns.SIZE}, null, null, null)) {
            if (c != null && c.moveToFirst() && !c.isNull(0)) return c.getLong(0);
        } catch (Exception ignored) {
            // unknown
        }
        return -1;
    }

    private static final int MAX_COPY = 150 * 1024;      // the Android clipboard refuses about 1 MB
    private static final int MAX_OPEN_BYTES = 25 * 1024 * 1024;

    /** Reads an encrypted file or Base64 text (Base64 is 4/3 larger than the 25 MB container limit). */
    private byte[] readUriBytes(Uri u) throws Exception {
        int max = (MAX_OPEN_BYTES / 3 + 2) * 4 + 64 * 1024;
        long known = uriSize(u);
        if (known > max) throw new Fss3.FssException("The file is too large. The limit is 25 MB. Open it in File Secure Suite 3 on a computer.");
        try (InputStream in = open(u)) {
            return LocalStore.readLimited(in, max);
        } catch (java.io.IOException e) {
            throw new Fss3.FssException("The file could not be read or exceeds the limit of 25 MB.");
        }
    }

    // ================================================================ activity results

    private void openDocument(int rc, String mime) {
        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType(mime);
        try {
            externalFlow = true;
            startActivityForResult(i, rc);
        } catch (ActivityNotFoundException e) {
            toast("No app available to pick a file.");
        }
    }

    private Runnable afterSave;      // runs once, when the file chosen in saveDocument is written

    private void saveDocument(byte[] data, String name, String mime) {
        afterSave = null;
        if (pendingSave != null) Arrays.fill(pendingSave, (byte) 0);
        pendingSave = data;
        Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType(mime);
        i.putExtra(Intent.EXTRA_TITLE, name);
        try {
            externalFlow = true;
            startActivityForResult(i, RC_SAVE);
        } catch (ActivityNotFoundException e) {
            pendingSave = null;
            toast("No app available to save files.");
        }
    }
    @Override
    protected void onActivityResult(int rc, int result, Intent data) {
        super.onActivityResult(rc, result, data);
        if (rc == RC_CONFIRM) {
            Runnable r = result == RESULT_OK ? authOk : authFail;
            authOk = authFail = null;
            if (r != null) r.run();
            return;
        }
        if (rc == RC_SAVE) {
            final byte[] bytes = pendingSave;
            final Runnable saved = afterSave;
            pendingSave = null;
            afterSave = null;
            if (result == RESULT_OK && bytes == null) toast("Not saved. The app was locked. Try again.");
            if (result != RESULT_OK || data == null || data.getData() == null || bytes == null) {
                if (bytes != null) Arrays.fill(bytes, (byte) 0);
                return;
            }
            final Uri dest = data.getData();
            runBusy("Saving", () -> {
                try (OutputStream o = getContentResolver().openOutputStream(dest, "wt")) {
                    if (o == null) throw new java.io.IOException("Cannot write the file.");
                    o.write(bytes);
                    return null;
                } finally {
                    Arrays.fill(bytes, (byte) 0);
                }
            }, r -> {
                toast("Saved.");
                if (saved != null) saved.run();
            }, this::error);
            return;
        }
        if (s == null) {
            if (result == RESULT_OK) toast("The app was locked. Unlock it and try again.");
            return;
        }
        if (rc == RC_WAV_REVEAL && result == RESULT_OK && data != null && data.getData() != null) {
            revealWav(data.getData());
        } else if (rc == RC_SEND_FILE && result == RESULT_OK && data != null && data.getData() != null) {
            loadFileToSend(data.getData());
        } else if (rc == RC_OPEN_FSS3 && result == RESULT_OK && data != null && data.getData() != null) {
            loadIncomingFile(data.getData());           // any received file: .fss3, WAV, text
        }
    }

    private InputStream open(Uri u) throws Exception {
        if ("file".equals(u.getScheme())) {
            File f = new File(u.getPath());
            if (!f.getCanonicalPath().startsWith(store.shareDir().getCanonicalPath())) throw new SecurityException();
            return new java.io.FileInputStream(f);
        }
        InputStream in = getContentResolver().openInputStream(u);
        if (in == null) throw new java.io.IOException("Cannot open the file.");
        return in;
    }

    // ================================================================ About, introduction, licenses

    static final String LNURL = "lnurl1dp68gurn8ghj7ampd3kx2ar0veekzar0wd5xjtnrdakj7tnhv4kxctttdehhw"
            + "m30d3h82unvwqhk6ctjd9skummcxu6qs3rtcq";     // same address as FSS and SonarLink desktop
    /** QR of LNURL, the same matrix as File Secure Suite and SonarLink desktop (CREDITS_QR_MATRIX). */
    private static final String[] CREDITS_QR = {
            "11111110001010100001110100001011101111111", "10000010010000000010000001011110001000001",
            "10111010111000000001111110101000101011101", "10111010111010101011100001111100001011101",
            "10111010110101110011011101100011101011101", "10000010101011010110001011110100001000001",
            "11111110101010101010101010101010101111111", "00000000110010001001011100011011000000000",
            "10111110011010010101101101010111101111100", "00010100010000010011010110101001011111111",
            "11001010110011001100000010110010000010000", "10000000110111010000110110100000010001010",
            "01001111001111010100101101110100100000111", "11001001001110100001100101101001111110001",
            "10111010111000011100110000111000101001000", "00011101110000000011010010111010010111010",
            "10010011000100100100000001001101110001111", "00101100000101000101111111101111101111011",
            "10001011111000001100100010010110000000100", "11110101111001000110111000010000100010011",
            "11010011111100010000001011100100100101110", "10000100111110011111111101101101111110111",
            "11011011100000101110110010011010110101100", "00101000000000001001011000001011001010010",
            "11110010000101100101001011111101100101111", "10100000001000100001110101001011101111111",
            "11001111001110001000011010011110011100100", "01001101110110110010010010011010111001000",
            "10000111110110011100001101110110100101110", "11110000001000001011100100001001011110011",
            "10100011110001110100010011011000010010100", "10010101011111101000110100111000100010011",
            "10111110111111101100100011000100111111101", "00000000100111111001111100101011100011001",
            "11111110000100100010000010110001101010010", "10000010100010110001010010110001100011010",
            "10111010111011011010001001001100111110111", "10111010111111011101101100101010000101011",
            "10111010101000101000111011110101011110100", "10000010010001011010011110110000100111010",
            "11111110100111010000101111111101000110100",
    };

    private static Bitmap creditsQr(int module) {
        int n = CREDITS_QR.length, quiet = 4, size = (n + 2 * quiet) * module;
        int[] px = new int[size * size];
        Arrays.fill(px, Color.WHITE);
        for (int y = 0; y < n; y++) {
            for (int x = 0; x < n; x++) {
                if (CREDITS_QR[y].charAt(x) != '1') continue;
                for (int dy = 0; dy < module; dy++) {
                    int row = ((y + quiet) * module + dy) * size + (x + quiet) * module;
                    Arrays.fill(px, row, row + module, Color.BLACK);
                }
            }
        }
        return Bitmap.createBitmap(px, size, size, Bitmap.Config.ARGB_8888);
    }

    private Runnable backAction;   // where the Back button goes from About / introduction

    @Override
    public void onBackPressed() {
        if (backAction != null) {
            Runnable r = backAction;
            backAction = null;
            r.run();
            return;
        }
        super.onBackPressed();
    }

    private void leaveOverlay() {
        backAction = null;
        if (s != null) showShell(); else showGate();
    }

    private void showAbout() {
        captureFieldsSafe();
        backAction = this::leaveOverlay;
        LinearLayout box = page();
        Button back = smallButton("← Back");
        back.setOnClickListener(v -> leaveOverlay());
        box.addView(back, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        box.addView(tv("About", 26, true, navy()));
        TextView desc = tv("Exchange messages and small files over sound, without network, cable or Bluetooth. SonarLink "
                + "Mobile works together with SonarLink for computers, File Secure Suite and QRVaultLink.", 15, true, ink());
        desc.setPadding(0, dp(12), 0, dp(8));
        box.addView(desc);
        if (s != null) aboutSecurity(box);
        box.addView(tv("Features", 17, true, navy()));
        box.addView(tv("• Chat over sound, with or without a password. The chat without a password also works with the "
                + "ggwave Waver app\n"
                + "• Text files up to 1 KB and key files up to 4 KB sent and received over sound\n"
                + "• Messages and files hidden in a WAV by SonarLink on a computer\n"
                + "• Encrypted FSS3 files and messages, SonarLink packets and the text of QRVaultLink QR codes", 14, false,
                ink()));
        box.addView(space(14));
        box.addView(tv("Security", 17, true, navy()));
        box.addView(tv("• FSS3 format of File Secure Suite 3, with Argon2id, HKDF-SHA-256 and AES-256-GCM\n"
                + "• Your own password, from 12 to 128 characters, or one generated by the app\n"
                + "• No keys and no contacts. A private key is accepted only if it has its own password\n"
                + "• App lock with fingerprint, face or phone PIN\n"
                + "• Messages, files and passwords are never saved by the app. The sound is never recorded\n"
                + "• Screenshots and screen recording are blocked, and the recent apps show no preview\n"
                + "• Copied texts and passwords are removed from the clipboard after 15 seconds\n"
                + "• No Internet permission and no backup", 14, false, ink()));
        box.addView(space(14));
        box.addView(tv("Limitations", 17, true, navy()));
        box.addView(tv("• Without a password, anyone who hears or records the sound can read the content\n"
                + "• People nearby can hear that you are transmitting\n"
                + "• A lost password cannot be recovered. There is no master key\n"
                + "• Never share the password over sound. Use a separate secure channel\n"
                + "• Content encrypted with keys or in the FSS2 format opens only in File Secure Suite 3 on a computer", 14,
                false, ink()));
        box.addView(space(14));
        box.addView(tv("A note on responsible use", 17, true, navy()));
        box.addView(tv("SonarLink Mobile is a neutral tool made to protect privacy. Each person is responsible for how "
                + "they use it. Please use it responsibly and lawfully. The software is open source and is provided as "
                + "is, without warranty. The author accepts no liability for how others use it.", 14, false, muted()));
        box.addView(space(14));
        box.addView(tv("Support the project with a Lightning donation", 17, true, navy()));
        LinearLayout don = new LinearLayout(this);
        don.setOrientation(LinearLayout.VERTICAL);
        don.setGravity(Gravity.CENTER_HORIZONTAL);
        don.setBackground(round(Color.WHITE, 16, border()));
        don.setPadding(dp(14), dp(12), dp(14), dp(12));
        ImageView qr = new ImageView(this);
        qr.setAdjustViewBounds(true);
        qr.setContentDescription("Lightning donation QR code");
        qr.setImageBitmap(creditsQr(12));
        don.addView(qr, new LinearLayout.LayoutParams(dp(200), dp(200)));
        TextView addr = tv(LNURL, 11, false, ink());
        addr.setTypeface(Typeface.MONOSPACE);
        addr.setTextIsSelectable(true);
        addr.setPadding(0, dp(8), 0, dp(4));
        don.addView(addr);
        Button copy = button("Copy Lightning address", false);
        copy.setOnClickListener(v -> copyToClipboard(LNURL, false));
        don.addView(copy, lpMatch());
        LinearLayout.LayoutParams dlp = lpMatch();
        dlp.setMargins(0, dp(6), 0, dp(6));
        box.addView(don, dlp);
        box.addView(space(14));
        box.addView(tv("Open source and licenses", 17, true, navy()));
        box.addView(tv("SonarLink Mobile © 2025-2026 is released under the MIT License.\n"
                + "The sound uses a Java version of ggwave © Georgi Gerganov, MIT License, with the Reed-Solomon code by "
                + "Mike Lubinets, MIT License, and the FFT by Takuya Ooura.\n"
                + "Argon2id and HKDF use Bouncy Castle © The Legion of the Bouncy Castle Inc., MIT License.\n"
                + "Guide, formats and source code are at github.com/marianopeluso/SonarLink", 14, false, ink()));
        LinearLayout r1 = row();
        Button mit = button("MIT License", false);
        mit.setOnClickListener(v -> showLicense("MIT License", R.raw.license_mit));
        Button gg = button("MIT License (ggwave)", false);
        gg.setOnClickListener(v -> showLicense("MIT License (ggwave)", R.raw.license_ggwave_mit));
        r1.addView(mit, weight());
        r1.addView(gg, weight());
        box.addView(r1);
        Button bc = button("MIT License (Bouncy Castle)", false);
        bc.setOnClickListener(v -> showLicense("MIT License (Bouncy Castle)", R.raw.license_bouncycastle));
        box.addView(bc, lpMatch());
        Button intro = button("Show the introduction again", false);
        intro.setOnClickListener(v -> showIntro(0, true));
        box.addView(intro, lpMatch());
        if (s != null) {
            box.addView(space(18));
            Button reset = button("RESET APP", false);
            reset.setTextColor(danger());
            reset.setOnClickListener(v -> resetApp());
            box.addView(reset, lpMatch());
            box.addView(tv("The app starts again as new. Files you saved are not deleted.", 12, false, muted()));
        }
        setContentView(scroll(box));
    }

    private void showLicense(String title, int rawId) {
        String text;
        try (InputStream in = getResources().openRawResource(rawId)) {
            text = new String(LocalStore.readLimited(in, 256 * 1024), StandardCharsets.UTF_8);
        } catch (Exception e) {
            text = "License text not available.";
        }
        TextView t = tv(text, 11, false, ink());
        t.setTypeface(Typeface.MONOSPACE);
        t.setTextIsSelectable(true);
        t.setPadding(dp(18), dp(10), dp(18), dp(10));
        ScrollView sv = new ScrollView(this);
        sv.addView(t);
        track(new AlertDialog.Builder(this).setTitle(title).setView(sv).setPositiveButton("Close", null).show());
    }

    private static final String[][] INTRO = {
            {"Welcome to SonarLink",
                    "Exchange messages and small files over sound, between phones and computers.\n"
                            + "\n"
                            + "No account, no server, no Internet permission. The sound is never recorded. Nothing is saved on "
                            + "the phone unless you choose to save it."},
            {"Password",
                    "With a password, the content is encrypted in the FSS3 format of File Secure Suite 3. Use your own "
                            + "password, from 12 to 128 characters, or let the app generate one. The other person enters the "
                            + "same password.\n"
                            + "\n"
                            + "Without a password, anyone who hears or records the sound can read the content."},
            {"How to transmit",
                    "• Keep the devices about 1 meter apart, in a quiet room.\n"
                            + "• Raise the media volume and allow the microphone when asked.\n"
                            + "• Each packet takes about 9 seconds. SonarLink is made for short messages and small files."},
            {"Before you send",
                    "• Never share the password over sound. Use a separate secure channel.\n"
                            + "• A lost password cannot be recovered.\n"
                            + "• The app locks after a period without activity and clears its content. You can change the time "
                            + "in About."}};

    private void showIntro(final int step, final boolean fromAbout) {
        backAction = step > 0 ? () -> showIntro(step - 1, fromAbout) : (fromAbout ? this::showAbout : this::finishIntro);
        LinearLayout box = page();
        box.addView(space(30));
        TextView dots = tv(stepDots(step), 16, true, accent());
        dots.setGravity(Gravity.CENTER);
        box.addView(dots);
        TextView t = tv(INTRO[step][0], 24, true, navy());
        t.setGravity(Gravity.CENTER);
        t.setPadding(0, dp(14), 0, dp(14));
        box.addView(t);
        box.addView(tv(INTRO[step][1], 16, false, ink()));
        box.addView(space(24));
        boolean last = step == INTRO.length - 1;
        Button next = button(last ? (fromAbout ? "Done" : "Get started") : "Next", true);
        next.setOnClickListener(v -> {
            if (!last) showIntro(step + 1, fromAbout);
            else if (fromAbout) showAbout();
            else finishIntro();
        });
        box.addView(next, lpMatch());
        if (!last) {
            TextView skip = link(fromAbout ? "Close" : "Skip");
            skip.setOnClickListener(v -> { if (fromAbout) showAbout(); else finishIntro(); });
            box.addView(skip);
        }
        setContentView(scroll(box));
    }

    private static String stepDots(int step) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < INTRO.length; i++) b.append(i == step ? "● " : "○ ");
        return b.toString().trim();
    }

    private void finishIntro() {
        backAction = null;
        quick.setIntroSeen(true);
        showGate();
    }

    private void captureFieldsSafe() {
        if (s != null) captureFields();
    }

    // ================================================================ clipboard & sharing

    private void copyToClipboard(String text, boolean sensitive) {
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        ClipData clip = ClipData.newPlainText(sensitive ? "SonarLink text" : "SonarLink", text);
        if (sensitive) {
            PersistableBundle extras = new PersistableBundle();
            extras.putBoolean("android.content.extra.IS_SENSITIVE", true);
            clip.getDescription().setExtras(extras);
        }
        ensureClipListener(cm);
        cm.setPrimaryClip(clip);
        ui.removeCallbacks(clipClear);
        if (sensitive) {
            clipText = text;
            clipSetAt = System.currentTimeMillis();
            clipChangedByOthers = false;
            ui.postDelayed(clipClear, CLIP_CLEAR_MS);
            toast("Copied. It will be removed from the clipboard in 15 seconds.");
        } else {
            clipText = null;
            toast("Copied.");
        }
    }

    private void ensureClipListener(ClipboardManager cm) {
        if (clipListener != null) return;
        clipListener = () -> {
            if (clipText != null && System.currentTimeMillis() - clipSetAt > 1000) clipChangedByOthers = true;
        };
        cm.addPrimaryClipChangedListener(clipListener);
    }

    /** Clears the clipboard only if it still holds the decrypted text we put there. */
    private void clearClipboardIfOurs() {
        ui.removeCallbacks(clipClear);
        if (clipText == null) return;
        String ours = clipText;
        clipText = null;
        try {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            boolean stillOurs;
            ClipData cur = null;
            try { cur = cm.getPrimaryClip(); } catch (Exception ignored) { }
            if (cur != null && cur.getItemCount() > 0) {
                CharSequence t = cur.getItemAt(0).getText();
                stillOurs = t != null && ours.contentEquals(t);
            } else {
                // Clipboard not readable from the background (Android 10+): rely on change tracking.
                stillOurs = !clipChangedByOthers && cur == null;
            }
            if (stillOurs) {
                if (Build.VERSION.SDK_INT >= 28) cm.clearPrimaryClip();
                else cm.setPrimaryClip(ClipData.newPlainText("", ""));
            }
        } catch (Exception ignored) {
            // best effort
        }
    }

    // ================================================================ background work

    private interface Work { Object run() throws Exception; }
    private interface Done { void run(Object r); }
    private interface Fail { void run(Exception e); }

    private void runBusy(String msg, Work work, Done done, Fail fail) {
        final ProgressDialog pd = new ProgressDialog(this);
        pd.setMessage(msg);
        pd.setCancelable(false);
        pd.show();
        progress = pd;
        final Session started = s;
        worker.submit(() -> {
            Object r = null;
            Exception err = null;
            try {
                r = work.run();
            } catch (Exception e) {
                err = e;
            } catch (OutOfMemoryError e) {
                err = new Fss3.FssException("This phone does not have enough memory for this file. Use File Secure Suite 3 on a computer.");
            }
            final Object fr = r;
            final Exception fe = err;
            ui.post(() -> {
                if (isFinishing() || isDestroyed()) return;
                try { pd.dismiss(); } catch (Exception ignored) { }
                if (progress == pd) progress = null;
                // Work started while unlocked is dropped if the app was locked in the meantime.
                if (started != null && s != started) return;
                if (fe != null) fail.run(fe); else done.run(fr);
            });
        });
    }

    private static String utf8Strict(byte[] b) throws Fss3.FssException {
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                    .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                    .decode(java.nio.ByteBuffer.wrap(b)).toString();
        } catch (java.nio.charset.CharacterCodingException e) {
            throw new Fss3.FssException("The content is not a valid text.");
        }
    }

    private void error(Exception e) {
        String m;
        if (e instanceof Fss3.FssException || e instanceof SonarCrypto.SonarException) m = e.getMessage();
        else if (e instanceof java.io.IOException) m = "A file could not be read or written.";
        else m = "The operation could not be completed.";
        alert("Operation not completed", m);
    }

    // ================================================================ UI helpers

    private void alert(String title, String msg) {
        track(new AlertDialog.Builder(this).setTitle(title).setMessage(msg).setPositiveButton("OK", null).show());
    }

    /** Remember open dialogs so that locking can close them (their actions need an unlocked session). */
    private void track(AlertDialog d) {
        openDialogs.add(d);
        d.setOnDismissListener(x -> openDialogs.remove(d));
    }

    private void dialog(String title, View body, String ok, Runnable action) {
        ScrollView sv = new ScrollView(this);
        sv.addView(body);
        final boolean needsSession = s != null;
        track(new AlertDialog.Builder(this).setTitle(title).setView(sv)
                .setNegativeButton("Cancel", null)
                .setPositiveButton(ok, (d, w) -> {
                    if (needsSession && s == null) return;
                    action.run();
                })
                .show());
    }

    /** Like dialog(), but the dialog stays open when the action returns false (e.g. a field to fix). */
    private AlertDialog dialogKeepOpen(String title, View body, String ok, java.util.function.BooleanSupplier action) {
        ScrollView sv = new ScrollView(this);
        sv.addView(body);
        final boolean needsSession = s != null;
        final AlertDialog d = new AlertDialog.Builder(this).setTitle(title).setView(sv)
                .setNegativeButton("Cancel", null)
                .setPositiveButton(ok, null)
                .create();
        d.setOnShowListener(x -> d.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            if (needsSession && s == null) {
                d.dismiss();
                return;
            }
            if (action.getAsBoolean()) d.dismiss();
        }));
        d.setCanceledOnTouchOutside(false);       // a file received in minutes is not lost by a stray tap
        d.show();
        track(d);
        return d;
    }

    private void toast(String m) {
        Toast.makeText(this, m, Toast.LENGTH_SHORT).show();
    }

    private LinearLayout page() {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        l.setPadding(dp(24), dp(20), dp(24), dp(30));
        l.setBackgroundColor(paper());
        return l;
    }

    private LinearLayout dialogBox() {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        l.setPadding(dp(22), dp(8), dp(22), 0);
        return l;
    }

    private ScrollView scroll(View v) {
        ScrollView s = new ScrollView(this);
        s.setFillViewport(true);
        s.setBackgroundColor(paper());
        s.addView(v);
        return s;
    }

    private View space(int h) {
        View v = new View(this);
        v.setLayoutParams(new LinearLayout.LayoutParams(1, dp(h)));
        return v;
    }

    private void header(String a, String b) {
        content.addView(tv(a, 24, true, navy()));
        TextView t = tv(b, 14, false, muted());
        t.setPadding(0, dp(2), 0, dp(12));
        content.addView(t);
    }

    private TextView label(String s) {
        TextView t = tv(s, 13, true, muted());
        t.setPadding(0, dp(12), 0, dp(4));
        return t;
    }

    private TextView note(String s) {
        TextView t = tv(s, 12, false, muted());
        t.setPadding(0, dp(6), 0, dp(6));
        return t;
    }

    private TextView warning(String s) {
        TextView t = tv("⚠ " + s, 13, true, Color.rgb(126, 75, 20));
        t.setBackground(round(Color.rgb(255, 241, 210), 12, 0));
        t.setPadding(dp(12), dp(8), dp(12), dp(8));
        LinearLayout.LayoutParams lp = lpMatch();
        lp.setMargins(0, dp(10), 0, dp(6));
        t.setLayoutParams(lp);
        return t;
    }

    private TextView output(String s) {
        TextView t = tv(s, 12, false, ink());
        t.setTypeface(Typeface.MONOSPACE);
        t.setTextIsSelectable(true);
        t.setMaxLines(10);
        t.setVerticalScrollBarEnabled(true);
        t.setMovementMethod(new android.text.method.ScrollingMovementMethod());
        t.setBackground(round(Color.WHITE, 12, border()));
        t.setPadding(dp(12), dp(10), dp(12), dp(10));
        return t;
    }

    private TextView tv(String s, int sp, boolean bold, int color) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(sp);
        t.setTextColor(color);
        t.setTypeface(Typeface.create("sans-serif", bold ? Typeface.BOLD : Typeface.NORMAL));
        t.setLineSpacing(0f, 1.1f);
        return t;
    }

    private TextView link(String s) {
        TextView v = tv(s, 14, true, accent());
        v.setGravity(Gravity.CENTER);
        v.setPadding(0, dp(22), 0, dp(10));
        return v;
    }

    private EditText baseField(LinearLayout parent, String hint) {
        EditText e = new EditText(this);
        e.setHint(hint);
        e.setTextColor(ink());
        e.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        e.setBackground(round(Color.WHITE, 12, border()));
        e.setPadding(dp(12), dp(10), dp(12), dp(10));
        e.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence c, int a, int b, int d) { }
            @Override public void onTextChanged(CharSequence c, int a, int b, int d) { armIdle(); }
            @Override public void afterTextChanged(Editable x) { }
        });
        LinearLayout.LayoutParams p = lpMatch();
        p.setMargins(0, dp(6), 0, dp(6));
        parent.addView(e, p);
        return e;
    }

    /** Show / Hide button for password fields (hidden by default, as in FSS3 Mobile). */
    private Button showButton(final EditText... fields) {
        final Button b = smallButton("Show");
        b.setOnClickListener(v -> {
            boolean on = !isVisiblePw(fields[0]);
            for (EditText e : fields) setPwVisible(e, on);
            b.setText(on ? "Hide" : "Show");
        });
        for (EditText e : fields) e.setTag(b);          // Generate shows the password and turns it into "Hide"
        return b;
    }

    private static boolean isVisiblePw(EditText e) {
        return (e.getInputType() & InputType.TYPE_MASK_VARIATION) == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD;
    }

    private void setPwVisible(EditText e, boolean on) {
        int sel = e.getSelectionEnd();
        e.setInputType(InputType.TYPE_CLASS_TEXT | (on ? InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
                : InputType.TYPE_TEXT_VARIATION_PASSWORD));
        e.setTypeface(Typeface.DEFAULT);
        e.setImeOptions(EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        if (sel >= 0) e.setSelection(Math.min(sel, e.length()));
        if (e.getTag() instanceof Button) ((Button) e.getTag()).setText(on ? "Hide" : "Show");
    }

    /** A password field to open content, with its Show / Hide button on the right. */
    private void showToggle(LinearLayout parent, final EditText... fields) {
        LinearLayout r = row();
        r.addView(showButton(fields), weight());
        parent.addView(r);
    }

    /** Password for encryption: the user's own (12-128 characters) or one generated by the app
     *  (12 random characters, as in FSS3 Mobile), with Show and Copy. With confirm, a second field. */
    private EditText[] passwordChoice(LinearLayout parent, String hint, boolean confirm) {
        final EditText p1 = passwordField(parent, hint);
        final EditText p2 = confirm ? passwordField(parent, "Repeat the password") : null;
        LinearLayout r = row();
        Button gen = smallButton("Generate");
        gen.setOnClickListener(v -> {
            String g = Fss3.generateCharacters();
            p1.setText(g);
            if (p2 != null) p2.setText(g);
            for (EditText e : p2 == null ? new EditText[]{p1} : new EditText[]{p1, p2}) setPwVisible(e, true);
            toast("Password generated. Keep a copy in a safe place.");
        });
        Button copy = smallButton("Copy");
        copy.setOnClickListener(v -> {
            String t = p1.getText().toString();
            if (!t.isEmpty()) copyToClipboard(t, true);
        });
        Button show = p2 == null ? showButton(p1) : showButton(p1, p2);
        r.addView(show, weight());
        r.addView(gen, weight());
        r.addView(copy, weight());
        parent.addView(r);
        return p2 == null ? new EditText[]{p1} : new EditText[]{p1, p2};
    }

    private EditText passwordChooser(LinearLayout parent, String hint) {
        return passwordChoice(parent, hint, false)[0];
    }

    private EditText passwordField(LinearLayout parent, String hint) {
        EditText e = baseField(parent, hint);
        e.setSingleLine(true);
        e.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        e.setImeOptions(EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        return e;
    }

    private EditText textField(LinearLayout parent, String hint, boolean multi) {
        EditText e = baseField(parent, hint);
        int type = InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS;
        if (multi) {
            type |= InputType.TYPE_TEXT_FLAG_MULTI_LINE;
            e.setMinLines(4);
            e.setMaxLines(12);
            e.setGravity(Gravity.TOP | Gravity.START);
        } else {
            e.setSingleLine(true);
        }
        e.setInputType(type);
        e.setImeOptions(EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        return e;
    }

    private Button button(String s, boolean primary) {
        Button b = new Button(this);
        b.setText(s);
        b.setAllCaps(false);
        b.setTextSize(14);
        b.setMinHeight(dp(48));
        b.setMinimumHeight(dp(48));
        b.setTextColor(primary ? Color.WHITE : navy());
        b.setBackground(round(primary ? accent() : Color.WHITE, 14, primary ? 0 : border()));
        b.setPadding(dp(10), dp(8), dp(10), dp(8));   // a wrapped label makes the button taller, never clipped
        b.setStateListAnimator(null);
        return b;
    }

    /** Full-width action with a bold title and a short hint underneath, clearly a button to tap. */
    private Button actionButton(String title, String hint) {
        Button b = new Button(this);
        android.text.SpannableStringBuilder t = new android.text.SpannableStringBuilder(title);
        t.setSpan(new android.text.style.StyleSpan(Typeface.BOLD), 0, title.length(), 0);
        int st = t.length() + 1;
        t.append("\n").append(hint);
        t.setSpan(new android.text.style.RelativeSizeSpan(0.82f), st, t.length(), 0);
        t.setSpan(new android.text.style.ForegroundColorSpan(muted()), st, t.length(), 0);
        b.setText(t);
        b.setAllCaps(false);
        b.setTextSize(15);
        b.setTextColor(accent());
        b.setGravity(Gravity.CENTER_VERTICAL | Gravity.START);
        b.setMinHeight(dp(56));
        b.setPadding(dp(14), dp(8), dp(14), dp(8));
        b.setBackground(round(soft(), 14, accent()));
        b.setStateListAnimator(null);
        return b;
    }

    private LinearLayout.LayoutParams lpMatchTop(int topDp) {
        LinearLayout.LayoutParams lp = lpMatch();
        lp.setMargins(0, dp(topDp), 0, 0);
        return lp;
    }

    private Button smallButton(String s) {
        Button b = button(s, false);
        b.setTextSize(13);
        b.setMinHeight(dp(38));
        b.setMinimumHeight(dp(38));
        b.setPadding(dp(10), dp(6), dp(10), dp(6));
        return b;
    }

    /** Header title. Name and version stay side by side when they fit. Otherwise the name gets
     *  a little smaller (not below 17sp) and, if that is still not enough, the version moves to
     *  its own line under the name. The About / Lock buttons keep their size. */
    private void fitTitle(final LinearLayout row, final TextView name, final TextView ver) {
        row.getViewTreeObserver().addOnPreDrawListener(new android.view.ViewTreeObserver.OnPreDrawListener() {
            @Override public boolean onPreDraw() {
                if (!row.getViewTreeObserver().isAlive()) return true;
                View parent = (View) row.getParent();
                int avail = parent == null ? 0 : parent.getWidth() - parent.getPaddingLeft() - parent.getPaddingRight();
                if (avail <= 0) return true;                 // not measured yet
                row.getViewTreeObserver().removeOnPreDrawListener(this);
                boolean changed = false;
                float min = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, 17, getResources().getDisplayMetrics());
                while (textWidth(name) + textWidth(ver) > avail && name.getTextSize() > min) {
                    name.setTextSize(TypedValue.COMPLEX_UNIT_PX, name.getTextSize() - 1f);
                    changed = true;
                }
                if (textWidth(name) + textWidth(ver) > avail) {
                    row.setOrientation(LinearLayout.VERTICAL);
                    ver.setText("v" + VERSION);
                    float min2 = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, 14, getResources().getDisplayMetrics());
                    while (textWidth(name) > avail && name.getTextSize() > min2) {
                        name.setTextSize(TypedValue.COMPLEX_UNIT_PX, name.getTextSize() - 1f);
                    }
                    changed = true;
                }
                return !changed;                             // draw again with the new layout
            }
        });
    }

    private static float textWidth(TextView t) {
        return t.getPaint().measureText(t.getText().toString()) + t.getPaddingLeft() + t.getPaddingRight() + 2f;
    }

    /** About / Lock in the header: one line, only as wide as their text. */
    private Button headerButton(String s) {
        Button b = smallButton(s);
        b.setMinWidth(0);
        b.setMinimumWidth(0);
        b.setSingleLine(true);
        return b;
    }

    private LinearLayout row() {
        LinearLayout r = new LinearLayout(this);
        r.setOrientation(LinearLayout.HORIZONTAL);
        r.setPadding(0, dp(6), 0, dp(2));
        stackIfWrapped(r, false);
        return r;
    }

    /**
     * Narrow screens or large system fonts (e.g. Huawei P50): when a button in a horizontal row would need
     * more than one line, the row turns vertical and every child takes the full width. With textsToo,
     * plain texts that wrap also trigger it (title row). Checked once, after the first layout.
     */
    private void stackIfWrapped(final LinearLayout r, final boolean textsToo) {
        r.getViewTreeObserver().addOnPreDrawListener(new android.view.ViewTreeObserver.OnPreDrawListener() {
            @Override public boolean onPreDraw() {
                if (!r.getViewTreeObserver().isAlive()) return true;
                r.getViewTreeObserver().removeOnPreDrawListener(this);
                if (r.getOrientation() != LinearLayout.HORIZONTAL || r.getChildCount() < 2) return true;
                boolean wrapped = false;
                for (int i = 0; i < r.getChildCount(); i++) {
                    View c = r.getChildAt(i);
                    if (!(c instanceof TextView) || c.getVisibility() == View.GONE) continue;
                    if (!(c instanceof Button) && !textsToo) continue;
                    if (((TextView) c).getLineCount() > 1) wrapped = true;
                }
                if (!wrapped) return true;
                r.setOrientation(LinearLayout.VERTICAL);
                for (int i = 0; i < r.getChildCount(); i++) {
                    View c = r.getChildAt(i);
                    LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                            textsToo ? ViewGroup.LayoutParams.WRAP_CONTENT : ViewGroup.LayoutParams.MATCH_PARENT,
                            c instanceof android.widget.Spinner ? dp(48) : ViewGroup.LayoutParams.WRAP_CONTENT);
                    lp.setMargins(0, i == 0 ? 0 : dp(textsToo ? 0 : 6), 0, 0);
                    c.setLayoutParams(lp);
                }
                return false;   // draw again with the new layout
            }
        });
    }

    private LinearLayout.LayoutParams weight() {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lp.setMargins(dp(3), 0, dp(3), 0);
        return lp;
    }

    private LinearLayout.LayoutParams lpMatch() {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(5), 0, dp(5));
        return lp;
    }

    private GradientDrawable round(int fill, int radius, int stroke) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(fill);
        g.setCornerRadius(dp(radius));
        if (stroke != 0) g.setStroke(dp(1), stroke);
        return g;
    }

    private int dp(int x) {
        return (int) (x * getResources().getDisplayMetrics().density + 0.5f);
    }

    /** Password as typed: no trimming (spaces are part of the password). */
    private static char[] chars(EditText e) {
        CharSequence t = e.getText();
        char[] c = new char[t.length()];
        for (int i = 0; i < c.length; i++) c[i] = t.charAt(i);
        return c;
    }

    // Palette of FSS desktop (blue / slate)
    private static int accent() { return Color.rgb(29, 78, 216); }      // #1D4ED8
    private static int soft() { return Color.rgb(219, 234, 254); }       // #DBEAFE
    private static int border() { return Color.rgb(203, 213, 225); }     // #CBD5E1
    private static int navy() { return Color.rgb(15, 23, 42); }         // #0F172A
    private static int ink() { return Color.rgb(30, 41, 59); }          // #1E293B
    private static int muted() { return Color.rgb(100, 116, 139); }     // #64748B
    private static int paper() { return Color.rgb(248, 250, 252); }     // #F8FAFC
    private static int danger() { return Color.rgb(180, 35, 24); }      // #B42318
}
