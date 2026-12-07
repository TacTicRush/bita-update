package org.bita.d4.keystoreprobe;

import android.app.Activity;
import android.content.pm.PackageManager;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;
import android.security.keystore.StrongBoxUnavailableException;
import android.util.Base64;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.Enumeration;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** Offline, fixed vector test only. Does not understand production release data. */
public final class ProbeActivity extends Activity {
    private static final String PROVIDER = "AndroidKeyStore";
    private static final String PREFIX = "bita-d4-probe-";
    private static final String ALGORITHM = "SHA256withRSA";
    private static final int RSA_BITS = 3072;
    private static final int BIOMETRIC = BiometricManager.Authenticators.BIOMETRIC_STRONG;
    private static final byte[] PAYLOAD =
        "BITA U1-D.4 hardware diagnostic ONLY\nfixed synthetic payload 01\n".getBytes(StandardCharsets.UTF_8);
    private static final ExecutorService WORKER = Executors.newSingleThreadExecutor();
    private Button generateButton, signButton, deleteButton;
    private TextView status, output;
    private TestKey active;
    private CancellationSignal cancel;
    private boolean busy;
    private volatile boolean destroyed;
    private volatile String ownedAlias;

    private static final class TestKey {
        final String alias, report;
        TestKey(String alias, String report) {
            this.alias = alias;
            this.report = report;
        }
    }

    private static final class CheckFailed extends Exception {
        CheckFailed(String reason) { super(reason); }
    }

    @Override public void onCreate(Bundle state) {
        super.onCreate(null); // no restoration of a pending transaction or result
        ScrollView scroll = new ScrollView(this);
        scroll.setFitsSystemWindows(true);
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        int pad = Math.round(getResources().getDisplayMetrics().density * 20);
        box.setPadding(pad, pad, pad, pad);
        scroll.addView(box);
        setContentView(scroll);
        TextView heading = new TextView(this);
        heading.setText("BITA D.4 · диагностическая проба\nНе является подписантом выпуска. Без сети.");
        heading.setTextSize(20);
        box.addView(heading);
        status = new TextView(this);
        status.setText("Шаг 1: создать временный ключ. Открытие приложения ничего не создаёт.");
        status.setTextSize(16);
        box.addView(status);
        generateButton = new Button(this);
        generateButton.setText("1. Создать новый тестовый ключ");
        generateButton.setOnClickListener(v -> generate());
        box.addView(generateButton);
        signButton = new Button(this);
        signButton.setText("2. Подписать фиксированный тест");
        signButton.setOnClickListener(v -> sign());
        box.addView(signButton);
        deleteButton = new Button(this);
        deleteButton.setText("3. Удалить все тестовые ключи пробы");
        deleteButton.setOnClickListener(v -> deleteKeys());
        box.addView(deleteButton);
        output = new TextView(this);
        output.setTextIsSelectable(true);
        box.addView(output);
        refresh();
    }

    private void refresh() {
        generateButton.setEnabled(!busy);
        signButton.setEnabled(!busy && active != null);
        deleteButton.setEnabled(!busy);
    }

    private void begin(String message) {
        busy = true;
        status.setText(message);
        output.setText("");
        refresh();
    }

    private void display(String message) {
        if (destroyed) return;
        busy = false;
        status.setText(message);
        refresh();
    }

    private String biometricBlocker() {
        BiometricManager manager = getSystemService(BiometricManager.class);
        if (manager == null) return "BIOMETRIC_STRONG недоступна.";
        int code = manager.canAuthenticate(BIOMETRIC);
        if (code == BiometricManager.BIOMETRIC_SUCCESS) return null;
        return "Требуется доступная и настроенная биометрия класса 3 (обычно отпечаток). Код Android: " + code + ".";
    }

    private static KeyStore store() throws Exception {
        KeyStore ks = KeyStore.getInstance(PROVIDER);
        ks.load(null);
        return ks;
    }

    private static int purge(KeyStore ks) throws Exception {
        List<String> testAliases = new ArrayList<>();
        Enumeration<String> aliases = ks.aliases();
        while (aliases.hasMoreElements()) {
            String alias = aliases.nextElement();
            if (alias.startsWith(PREFIX)) testAliases.add(alias);
        }
        for (String alias : testAliases) {
            ks.deleteEntry(alias);
            require(!ks.containsAlias(alias), "Ключ пробы не удалён.");
        }
        return testAliases.size();
    }

    private static void create(String alias, boolean strongBox) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, PROVIDER);
        generator.initialize(new KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setKeySize(RSA_BITS)
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1)
            .setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            .setInvalidatedByBiometricEnrollment(true)
            .setUnlockedDeviceRequired(true)
            .setKeyValidityForOriginationEnd(new Date(System.currentTimeMillis() + 15 * 60 * 1000L))
            .setIsStrongBoxBacked(strongBox)
            .build());
        generator.generateKeyPair();
    }

    private static boolean strongBoxUnavailable(Exception failure) {
        Throwable cause = failure;
        for (int i = 0; cause != null && i < 8; i++, cause = cause.getCause()) {
            if (cause instanceof StrongBoxUnavailableException) return true;
        }
        return false;
    }

    private static void require(boolean passed, String reason) throws CheckFailed {
        if (!passed) throw new CheckFailed(reason);
    }

    private static String check(KeyStore.PrivateKeyEntry entry, boolean strongBoxRequested) throws Exception {
        require(entry != null, "Не найдена пара ключей AndroidKeyStore.");
        PrivateKey key = entry.getPrivateKey();
        PublicKey pub = entry.getCertificate().getPublicKey();
        KeyInfo info = KeyFactory.getInstance(KeyProperties.KEY_ALGORITHM_RSA, PROVIDER)
            .getKeySpec(key, KeyInfo.class);
        int level = info.getSecurityLevel();
        boolean strongBox = level == KeyProperties.SECURITY_LEVEL_STRONGBOX;
        boolean tee = level == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT;
        require(strongBox || tee, level == KeyProperties.SECURITY_LEVEL_SOFTWARE
            ? "SOFTWARE отклонён. Подпись недоступна." : "Неизвестный уровень защиты отклонён.");
        require(!strongBoxRequested || strongBox, "StrongBox заявлен, но KeyInfo не подтвердил StrongBox.");
        require(info.getOrigin() == KeyProperties.ORIGIN_GENERATED
            && info.getKeySize() == RSA_BITS && pub instanceof RSAPublicKey
            && ((RSAPublicKey) pub).getModulus().bitLength() == RSA_BITS
            && key.getEncoded() == null && key.getFormat() == null,
            "Неподходящий размер, происхождение или ключ допускает экспорт.");
        require(info.getPurposes() == KeyProperties.PURPOSE_SIGN
            && Arrays.equals(info.getDigests(), new String[] {KeyProperties.DIGEST_SHA256})
            && Arrays.equals(info.getSignaturePaddings(), new String[] {KeyProperties.SIGNATURE_PADDING_RSA_PKCS1}),
            "Разрешённые криптографические операции не соответствуют пробе.");
        require(info.isUserAuthenticationRequired()
            && info.getUserAuthenticationType() == KeyProperties.AUTH_BIOMETRIC_STRONG
            && info.getUserAuthenticationValidityDurationSeconds() == -1
            && info.isUserAuthenticationRequirementEnforcedBySecureHardware()
            && info.isInvalidatedByBiometricEnrollment(),
            "Не подтверждены аппаратная биометрия класса 3 и проверка на каждую операцию.");
        return strongBox ? "StrongBox" : "TEE";
    }

    private static KeyStore.PrivateKeyEntry lookup(KeyStore ks, String alias) throws Exception {
        KeyStore.Entry value = ks.getEntry(alias, null);
        return value instanceof KeyStore.PrivateKeyEntry ? (KeyStore.PrivateKeyEntry) value : null;
    }

    private void generate() {
        if (busy) return;
        String blocker = biometricBlocker();
        if (blocker != null) {
            output.setText("");
            display(blocker);
            return;
        }
        begin("Создание временного RSA‑3072…");
        active = null;
        final boolean advertised = getPackageManager().hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE);
        WORKER.execute(() -> {
            if (destroyed) return;
            String alias = PREFIX + UUID.randomUUID().toString();
            ownedAlias = alias;
            try {
                KeyStore ks = store();
                purge(ks);
                boolean attemptStrongBox = advertised;
                String note = advertised ? "" : "StrongBox не заявлен устройством; проверен аппаратный TEE. ";
                try {
                    create(alias, attemptStrongBox);
                } catch (Exception failure) {
                    if (!attemptStrongBox || !strongBoxUnavailable(failure)) throw failure;
                    if (ks.containsAlias(alias)) ks.deleteEntry(alias);
                    attemptStrongBox = false;
                    note = "StrongBox не поддержал эту пробу RSA‑3072; проверен аппаратный TEE. ";
                    create(alias, false);
                }
                String level = check(lookup(store(), alias), attemptStrongBox);
                TestKey key = new TestKey(alias, "Уровень: " + level
                    + ". " + note + "RSA‑3072, аппаратная биометрия на каждую операцию. Ключ только для пробы (до 15 мин).");
                runOnUiThread(() -> {
                    if (destroyed) return;
                    active = key;
                    display(key.report);
                });
            } catch (Exception failure) {
                try {
                    KeyStore ks = store();
                    if (ks.containsAlias(alias)) ks.deleteEntry(alias);
                } catch (Exception ignored) { /* deletion button can retry */ }
                showFailure(failure);
            }
        });
    }

    private void sign() {
        if (busy || active == null) return;
        String blocker = biometricBlocker();
        if (blocker != null) {
            output.setText("");
            display(blocker);
            return;
        }
        TestKey key = active;
        begin(key.report + "\nПодготовка биометрической проверки…");
        WORKER.execute(() -> {
            try {
                KeyStore.PrivateKeyEntry entry = lookup(store(), key.alias);
                check(entry, false);
                Signature candidate = Signature.getInstance(ALGORITHM);
                candidate.initSign(entry.getPrivateKey());
                PublicKey pub = entry.getCertificate().getPublicKey();
                runOnUiThread(() -> {
                    if (!destroyed) authenticate(key, candidate, pub);
                });
            } catch (Exception failure) {
                showFailure(failure);
            }
        });
    }

    private void authenticate(TestKey key, Signature candidate, PublicKey pub) {
        CancellationSignal signal = new CancellationSignal();
        cancel = signal;
        try {
            BiometricPrompt prompt = new BiometricPrompt.Builder(this)
                .setTitle("Диагностическая подпись BITA")
                .setSubtitle("Только фиксированный тест. Не подпись выпуска.")
                .setAllowedAuthenticators(BIOMETRIC)
                .setNegativeButton("Отмена", getMainExecutor(), (dialog, button) -> {
                    if (cancel == signal) {
                        cancel = null;
                        signal.cancel();
                        display(key.report + "\nОтменено. Подпись не выдана.");
                    }
                }).build();
            prompt.authenticate(new BiometricPrompt.CryptoObject(candidate), signal, getMainExecutor(),
                new BiometricPrompt.AuthenticationCallback() {
                    @Override public void onAuthenticationError(int code, CharSequence detail) {
                        if (cancel != signal || destroyed) return;
                        cancel = null;
                        display(key.report + "\nПодпись не выдана. Код Android: " + code + ".");
                    }

                    @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                        if (cancel != signal || destroyed) return;
                        cancel = null;
                        BiometricPrompt.CryptoObject crypto = result.getCryptoObject();
                        if (result.getAuthenticationType() != BiometricPrompt.AUTHENTICATION_RESULT_TYPE_BIOMETRIC
                            || crypto == null || crypto.getSignature() != candidate || active != key) {
                            display("Отказ: Android не вернул ожидаемую подтверждённую операцию. Подпись не выдана.");
                            return;
                        }
                        WORKER.execute(() -> finishSignature(key, crypto.getSignature(), pub));
                    }
                });
        } catch (RuntimeException error) {
            cancel = null;
            signal.cancel();
            display("Не удалось открыть системный запрос биометрии. Подпись не выдана.");
        }
    }

    private void finishSignature(TestKey key, Signature sig, PublicKey pub) {
        if (destroyed) return;
        try {
            sig.update(PAYLOAD);
            byte[] signed = sig.sign();
            Signature verifier = Signature.getInstance(ALGORITHM);
            verifier.initVerify(pub);
            verifier.update(PAYLOAD);
            require(signed.length == RSA_BITS / 8 && verifier.verify(signed), "Локальная проверка подписи не прошла.");
            byte[] encoded = pub.getEncoded();
            String publicEvidence = "{\"public_key_der_b64\":\"" + Base64.encodeToString(encoded, Base64.NO_WRAP)
                + "\",\"signature_b64\":\"" + Base64.encodeToString(signed, Base64.NO_WRAP) + "\"}";
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(PAYLOAD);
            StringBuilder hex = new StringBuilder();
            for (byte b : hash) {
                hex.append(Character.forDigit((b & 0xF0) >>> 4, 16));
                hex.append(Character.forDigit(b & 0x0F, 16));
            }
            runOnUiThread(() -> {
                if (destroyed || active != key) return;
                output.setText(publicEvidence);
                display(key.report + "\nПодпись проверена. SHA‑256 фиксированного теста: " + hex);
            });
        } catch (Exception failure) {
            showFailure(failure);
        }
    }

    private void deleteKeys() {
        if (busy) return;
        begin("Удаление ключей этой пробы…");
        active = null;
        WORKER.execute(() -> {
            try {
                int count = purge(store());
                runOnUiThread(() -> display("Удалено: " + count + ". Ключей диагностической пробы не осталось."));
            } catch (Exception failure) {
                showFailure(failure);
            }
        });
    }

    private void showFailure(Exception error) {
        String message = error instanceof CheckFailed ? error.getMessage()
            : "Keystore/Android отклонил операцию (" + error.getClass().getSimpleName() + ").";
        runOnUiThread(() -> display(message + " Результат не выдан."));
    }

    @Override protected void onDestroy() {
        destroyed = true;
        if (cancel != null) cancel.cancel();
        if (output != null) output.setText("");
        WORKER.execute(() -> {
            try {
                String alias = ownedAlias;
                if (alias != null) {
                    KeyStore ks = store();
                    if (ks.containsAlias(alias)) ks.deleteEntry(alias);
                }
            } catch (Exception ignored) { /* explicit cleanup on reopen */ }
        });
        super.onDestroy();
    }
}
