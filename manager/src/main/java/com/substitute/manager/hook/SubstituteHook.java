package com.substitute.manager.hook;

import android.app.Activity;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ActivityInfo;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.content.pm.SigningInfo;
import android.os.SystemClock;
import android.provider.Settings;
import android.text.TextUtils;
import android.util.Log;
import android.view.View;
import android.widget.CompoundButton;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

import io.github.libxposed.api.XposedModule;
import io.github.libxposed.api.XposedModuleInterface;

/**
 * Optional LSPosed companion hooks bundled with Substitute.
 *
 * HyperOS (CN ROM) pins the Credential Manager hybrid service and the credential chooser UI
 * to Xiaomi's password manager, and Google Password Manager rejects WebAuthn origin
 * assertions coming from non-allowlisted apps such as Telegram forks. These hooks are only
 * active when the user enables Substitute in LSPosed and grants the matching scopes.
 */
public final class SubstituteHook extends XposedModule {

    private static final String TAG = "SubstituteHook";

    private static final String HYPEROS_PROP = "ro.mi.os.version.name";
    private static final String MIUI_PROP = "ro.miui.ui.version.name";

    private static final String GMS_PACKAGE = "com.google.android.gms";
    private static final String GMS_HYBRID_SERVICE =
            "com.google.android.gms/.auth.api.credentials.credman.service.RemoteService";
    private static final String GMS_CHOOSER_COMPONENT =
            "com.google.android.gms/.identitycredentials.ui.CredentialChooserActivity";
    private static final String GMS_PASSKEY_SERVICE =
            "com.google.android.gms/com.google.android.gms.auth.api.credentials.credman.service.PasswordAndPasskeyService";
    private static final String TRUSTED_BROWSER_PACKAGE = "com.android.chrome";

    private static final String SECURITY_CENTER_PACKAGE = "com.miui.securitycenter";
    private static final String SETTINGS_PACKAGE = "com.android.settings";
    private static final String MIUI_PASSWORDS_PACKAGE = "com.miui.passwords";
    private static final String MIUI_CONTENT_CATCHER_PACKAGE = "com.miui.contentcatcher";

    /** Telegram fork whose asserted web origin GPM otherwise refuses (not on its privileged allowlist). */
    private static final String NAGRAMX_PACKAGE = "fork.risin42.nagramx";
    private static final String NAGRAMX_CERT_SHA256 =
            "1A:05:A2:30:B7:D3:C4:70:3C:79:A5:BA:F8:72:39:61:12:66:9C:4D:71:64:74:BE:6F:9E:82:47:A5:4C:45:63";

    /** Secure setting shared with the app: "all" (default) or "strict". */
    static final String KEY_COMPAT_MODE = "substitute_passkey_compat_mode";
    static final String COMPAT_MODE_ALL = "all";
    static final String COMPAT_MODE_STRICT = "strict";
    private static final int PROVIDER_FILTER_USER_PROVIDERS_ONLY = 2;

    private static final String[] CREDENTIAL_SETTING_KEYS = {
            "credential_service", "credential_service_primary", "autofill_service"
    };

    private static final String[] TRUSTED_BROWSER_FALLBACKS = {
            "com.android.chrome",
            "org.mozilla.firefox",
            "com.microsoft.emmx",
            "com.brave.browser",
            "com.sec.android.app.sbrowser",
            "com.android.browser"
    };

    private static volatile TrustedBrowser cachedTrustedBrowser;
    private static volatile String cachedCompatMode;
    private static volatile long cachedCompatModeAt;

    private String processName = "";

    @Override
    public void onModuleLoaded(XposedModuleInterface.ModuleLoadedParam param) {
        processName = param.getProcessName();
        log(Log.INFO, TAG, "loaded in process " + processName);
    }

    @Override
    public void onSystemServerStarting(XposedModuleInterface.SystemServerStartingParam param) {
        if (!isHyperOs()) {
            log(Log.INFO, TAG, "not HyperOS, system_server hooks skipped");
            return;
        }
        ClassLoader loader = param.getClassLoader();
        try {
            hookRequestSession(loader);
            log(Log.INFO, TAG, "RequestSession hybrid-service hook ready");
        } catch (Throwable tr) {
            log(Log.ERROR, TAG, "RequestSession hook unavailable", tr);
        }
        try {
            hookIntentFactory(loader);
            log(Log.INFO, TAG, "IntentFactory OEM chooser hook ready");
        } catch (Throwable tr) {
            log(Log.ERROR, TAG, "IntentFactory hook unavailable", tr);
        }
        try {
            hookCredentialProviderList(loader);
            log(Log.INFO, TAG, "CredentialProviderInfoFactory guard hook ready");
        } catch (Throwable tr) {
            log(Log.WARN, TAG, "CredentialProviderInfoFactory guard unavailable", tr);
        }
    }

    @Override
    public void onPackageReady(XposedModuleInterface.PackageReadyParam param) {
        if (!param.isFirstPackage()) {
            return;
        }
        String packageName = param.getPackageName();
        try {
            if (GMS_PACKAGE.equals(packageName)) {
                ClassLoader loader = param.getClassLoader();
                boolean unlockInstalled = false;
                if (GMS_PACKAGE.equals(processName)) {
                    String apkPath = gmsBaseApkPath();
                    if (apkPath != null) {
                        unlockInstalled = GmsOriginUnlock.INSTANCE.install(this, loader, apkPath);
                    } else {
                        log(Log.WARN, TAG, "GMS base APK path unavailable, using impersonation fallback");
                    }
                }
                hookGmsCallingAppInfo(loader);
                log(Log.INFO, TAG, "GMS CallingAppInfo origin hook ready (dexkitUnlock="
                        + unlockInstalled + ", process=" + processName + ")");
            } else if (SETTINGS_PACKAGE.equals(packageName)) {
                hookCredentialWriteGuard();
                log(Log.INFO, TAG, "credential write guard ready for " + packageName);
                hookSettingsHooks(param.getClassLoader());
            } else if (SECURITY_CENTER_PACKAGE.equals(packageName)) {
                hookCredentialWriteGuard();
                log(Log.INFO, TAG, "credential write guard ready for " + packageName);
            }
        } catch (Throwable tr) {
            log(Log.ERROR, TAG, "package hooks failed for " + packageName, tr);
        }
    }

    // ---------------------------------------------------------------------------------------
    // system_server: make Google Play services the trusted hybrid credential service and
    // route the OEM credential chooser to the GMS picker UI.
    // ---------------------------------------------------------------------------------------

    private void hookRequestSession(ClassLoader loader) throws ReflectiveOperationException {
        Class<?> sessionClass = Class.forName(
                "com.android.server.credentials.RequestSession", false, loader);
        Field hybridField = accessibleField(sessionClass, "mHybridService");
        Field contextField = accessibleField(sessionClass, "mContext");

        deoptimizeByName(loader, "com.android.server.credentials.ProviderGetSession", "createNewSession");
        deoptimizeByName(loader, "com.android.server.credentials.ProviderCreateSession", "createNewSession");

        int hooked = 0;
        for (Constructor<?> ctor : sessionClass.getDeclaredConstructors()) {
            ctor.setAccessible(true);
            deoptimizeQuietly(ctor);
            hook(ctor).intercept(chain -> {
                Object result = chain.proceed();
                Object self = chain.getThisObject();
                if (self != null) {
                    try {
                        Object ctx = contextField.get(self);
                        if (ctx instanceof Context context && isGmsHybridServiceAvailable(context)) {
                            hybridField.set(self, GMS_HYBRID_SERVICE);
                        }
                    } catch (Throwable tr) {
                        log(Log.WARN, TAG, "could not update mHybridService: " + tr);
                    }
                }
                return result;
            });
            hooked++;
        }
        if (hooked == 0) {
            throw new NoSuchMethodException("RequestSession constructors not found");
        }
    }

    private void hookIntentFactory(ClassLoader loader) throws ReflectiveOperationException {
        Class<?> factoryClass = Class.forName(
                "android.credentials.selection.IntentFactory", false, loader);
        Class<?> builderClass = Class.forName(
                "android.credentials.selection.IntentCreationResult$Builder", false, loader);
        Class<?> statusEnumClass = Class.forName(
                "android.credentials.selection.IntentCreationResult$OemUiUsageStatus", false, loader);
        Object statusSuccess = findEnumConstant(statusEnumClass, "SUCCESS");
        if (statusSuccess == null) {
            throw new NoSuchFieldException("OemUiUsageStatus.SUCCESS");
        }
        Method setOemPackage = builderClass.getMethod("setOemUiPackageName", String.class);
        Method setOemStatus = builderClass.getMethod("setOemUiUsageStatus", statusEnumClass);

        for (Method method : factoryClass.getDeclaredMethods()) {
            if (method.getName().startsWith("createCredentialSelectorIntent")) {
                deoptimizeQuietly(method);
            }
        }

        int hooked = 0;
        for (Method method : factoryClass.getDeclaredMethods()) {
            if (!"getOemOverrideComponentName".equals(method.getName())) {
                continue;
            }
            Class<?>[] params = method.getParameterTypes();
            if (params.length < 2 || params[0] != Context.class || params[1] != builderClass) {
                continue;
            }
            method.setAccessible(true);
            deoptimizeQuietly(method);
            hook(method).intercept(chain -> {
                Object existing = chain.proceed();
                if (existing instanceof ComponentName
                        && GMS_PACKAGE.equals(((ComponentName) existing).getPackageName())) {
                    return existing;
                }
                Object ctx = chain.getArg(0);
                Object builder = chain.getArg(1);
                if (ctx instanceof Context && builder != null) {
                    ComponentName chooser = resolveEnabledGmsChooser((Context) ctx);
                    if (chooser != null) {
                        try {
                            setOemPackage.invoke(builder, chooser.getPackageName());
                            setOemStatus.invoke(builder, statusSuccess);
                            return chooser;
                        } catch (ReflectiveOperationException | RuntimeException ignored) {
                            // Fall back to the original result.
                        }
                    }
                }
                return existing;
            });
            hooked++;
        }
        if (hooked == 0) {
            throw new NoSuchMethodException("getOemOverrideComponentName not found");
        }
    }

    /**
     * Defensive guard: if HyperOS filters the GMS passkey provider out of the provider list
     * returned to Settings / Google Password Manager, append it back when it is enabled in
     * Settings.Secure.credential_service.
     */
    private void hookCredentialProviderList(ClassLoader loader) throws ReflectiveOperationException {
        Class<?> factory = Class.forName(
                "android.service.credentials.CredentialProviderInfoFactory", false, loader);
        Class<?> infoClass = Class.forName("android.credentials.CredentialProviderInfo", false, loader);
        Method target = factory.getDeclaredMethod("getCredentialProviderServices",
                Context.class, int.class, int.class, java.util.Set.class, java.util.Set.class);
        Method create = factory.getMethod("create",
                Context.class, ComponentName.class, int.class, boolean.class, boolean.class);
        Method getServiceInfo = infoClass.getMethod("getServiceInfo");
        target.setAccessible(true);
        deoptimizeQuietly(target);
        ComponentName gmsComponent = ComponentName.unflattenFromString(GMS_PASSKEY_SERVICE);
        hook(target).intercept(chain -> {
            Object result = chain.proceed();
            if (!(result instanceof List) || gmsComponent == null) {
                return result;
            }
            List<?> original = (List<?>) result;
            for (Object info : original) {
                if (info == null) continue;
                try {
                    Object serviceInfo = getServiceInfo.invoke(info);
                    if (serviceInfo instanceof ServiceInfo
                            && GMS_PACKAGE.equals(((ServiceInfo) serviceInfo).packageName)) {
                        return result;
                    }
                } catch (ReflectiveOperationException | RuntimeException ignored) {
                }
            }
            Object ctxObj = chain.getArg(0);
            Object userIdObj = chain.getArg(1);
            Object enabledObj = chain.getArg(3);
            Object primaryObj = chain.getArg(4);
            if (!(ctxObj instanceof Context) || !(userIdObj instanceof Integer)
                    || !(enabledObj instanceof java.util.Set)) {
                return result;
            }
            java.util.Set<?> enabled = (java.util.Set<?>) enabledObj;
            if (!enabled.contains(gmsComponent)) {
                return result;
            }
            try {
                boolean isPrimary = primaryObj instanceof java.util.Set
                        && ((java.util.Set<?>) primaryObj).contains(gmsComponent);
                Object extra = create.invoke(null, ctxObj, gmsComponent,
                        userIdObj, false, isPrimary);
                if (extra != null) {
                    List<Object> copy = new ArrayList<>(original.size() + 1);
                    copy.addAll(original);
                    copy.add(extra);
                    log(Log.INFO, TAG, "re-appended filtered GMS passkey provider to provider list");
                    return copy;
                }
            } catch (ReflectiveOperationException | RuntimeException ignored) {
            }
            return result;
        });
    }

    // ---------------------------------------------------------------------------------------
    // GMS: Telegram forks assert https://telegram.org as WebAuthn origin, which GPM rejects
    // unless the calling package is on the privileged caller allowlist. Present those calls
    // as if they came from the trusted browser package so GPM resolves the asserted origin.
    // ---------------------------------------------------------------------------------------

    private void hookGmsCallingAppInfo(ClassLoader loader) throws ReflectiveOperationException {
        String[] requestClasses = {
                "android.service.credentials.BeginCreateCredentialRequest",
                "android.service.credentials.BeginGetCredentialRequest"
        };
        int hooked = 0;
        for (String className : requestClasses) {
            Class<?> requestClass;
            try {
                requestClass = Class.forName(className, false, loader);
            } catch (ClassNotFoundException ignored) {
                continue;
            }
            Method getCallingAppInfo;
            try {
                getCallingAppInfo = requestClass.getDeclaredMethod("getCallingAppInfo");
            } catch (NoSuchMethodException ignored) {
                continue;
            }
            getCallingAppInfo.setAccessible(true);
            hook(getCallingAppInfo).intercept(chain -> {
                Object result = chain.proceed();
                if (!(result instanceof android.service.credentials.CallingAppInfo)) {
                    return result;
                }
                android.service.credentials.CallingAppInfo original =
                        (android.service.credentials.CallingAppInfo) result;
                if (GmsOriginUnlock.INSTANCE.isInstalled()) {
                    return result;
                }
                String origin = original.getOrigin();
                String callingPackage = original.getPackageName();
                if (TextUtils.isEmpty(origin)) {
                    return result;
                }
                TrustedBrowser browser = resolveTrustedBrowser();
                if (browser == null) {
                    log(Log.WARN, TAG, "no trusted browser available to impersonate");
                    return result;
                }
                if (!shouldSpoofCallingApp(original, browser)) {
                    return result;
                }
                try {
                    log(Log.INFO, TAG, "spoofing origin caller " + callingPackage
                            + " as " + browser.packageName + " (origin=" + origin + ")");
                    return new android.service.credentials.CallingAppInfo(
                            browser.packageName, browser.signingInfo, origin);
                } catch (Throwable tr) {
                    log(Log.WARN, TAG, "CallingAppInfo spoof failed: " + tr);
                    return result;
                }
            });
            hooked++;
        }
        if (hooked == 0) {
            throw new NoSuchMethodException("Begin*CredentialRequest.getCallingAppInfo not found");
        }
    }

    /**
     * Compatibility mode ("all", default) lets every app that asserts a web origin be
     * presented as the trusted browser, so all Telegram clients and any domestic or
     * international Credential Manager app can use Google Password Manager. Strict mode
     * limits this to the exact NagramX package with the known signing certificate.
     */
    private static boolean shouldSpoofCallingApp(
            android.service.credentials.CallingAppInfo info, TrustedBrowser browser) {
        String packageName = info.getPackageName();
        if (packageName == null || packageName.equals(browser.packageName)) {
            return false;
        }
        return isOriginAllowed(packageName, info.getSigningInfo());
    }

    /** Shared policy used by both the DexKit origin unlock and the impersonation fallback. */
    static boolean isOriginAllowed(String packageName, SigningInfo signingInfo) {
        if (packageName == null) {
            return false;
        }
        if (COMPAT_MODE_STRICT.equals(compatMode())) {
            if (!NAGRAMX_PACKAGE.equals(packageName)) {
                return false;
            }
            return NAGRAMX_CERT_SHA256.equalsIgnoreCase(certificateSha256(signingInfo));
        }
        return true;
    }

    private static String compatMode() {
        long now = SystemClock.elapsedRealtime();
        String cached = cachedCompatMode;
        if (cached != null && now - cachedCompatModeAt < 2000L) {
            return cached;
        }
        String mode = COMPAT_MODE_ALL;
        try {
            Context context = currentContext();
            if (context != null) {
                String value = Settings.Secure.getString(
                        context.getContentResolver(), KEY_COMPAT_MODE);
                if (COMPAT_MODE_STRICT.equals(value)) {
                    mode = COMPAT_MODE_STRICT;
                }
            }
        } catch (Throwable ignored) {
        }
        cachedCompatMode = mode;
        cachedCompatModeAt = now;
        return mode;
    }

    private static String certificateSha256(SigningInfo signingInfo) {
        if (signingInfo == null) {
            return null;
        }
        android.content.pm.Signature[] signatures = signingInfo.hasMultipleSigners()
                ? signingInfo.getApkContentsSigners()
                : signingInfo.getSigningCertificateHistory();
        if (signatures == null || signatures.length == 0) {
            return null;
        }
        try {
            java.security.MessageDigest digest = java.security.MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(signatures[0].toByteArray());
            StringBuilder builder = new StringBuilder(hash.length * 3);
            for (int i = 0; i < hash.length; i++) {
                if (i > 0) {
                    builder.append(':');
                }
                builder.append(String.format(Locale.ROOT, "%02X", hash[i] & 0xFF));
            }
            return builder.toString();
        } catch (java.security.NoSuchAlgorithmException ignored) {
            return null;
        }
    }

    private TrustedBrowser resolveTrustedBrowser() {
        TrustedBrowser cached = cachedTrustedBrowser;
        if (cached != null) {
            return cached;
        }
        synchronized (SubstituteHook.class) {
            if (cachedTrustedBrowser == null) {
                cachedTrustedBrowser = findTrustedBrowser();
            }
            return cachedTrustedBrowser;
        }
    }

    private TrustedBrowser findTrustedBrowser() {
        Context context = currentContext();
        if (context == null) {
            return null;
        }
        PackageManager pm = context.getPackageManager();
        // Prefer Chrome, then other known browsers, then Xiaomi's built-in browser.
        for (String pkg : TRUSTED_BROWSER_FALLBACKS) {
            try {
                PackageInfo info = pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES);
                if (info.signingInfo != null) {
                    return new TrustedBrowser(pkg, info.signingInfo);
                }
            } catch (PackageManager.NameNotFoundException ignored) {
                // Try the next candidate.
            } catch (Throwable tr) {
                log(Log.WARN, TAG, "signing info lookup failed for " + pkg + ": " + tr);
            }
        }
        return null;
    }

    private static String gmsBaseApkPath() {
        try {
            Context context = currentContext();
            if (context != null) {
                return context.getPackageManager()
                        .getApplicationInfo(GMS_PACKAGE, 0).sourceDir;
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static Context currentContext() {
        try {
            Class<?> activityThread = Class.forName("android.app.ActivityThread");
            Method currentApplication = activityThread.getDeclaredMethod("currentApplication");
            currentApplication.setAccessible(true);
            Object app = currentApplication.invoke(null);
            if (app instanceof Context) {
                return (Context) app;
            }
            Method currentThread = activityThread.getDeclaredMethod("currentActivityThread");
            currentThread.setAccessible(true);
            Object thread = currentThread.invoke(null);
            if (thread != null) {
                Method getSystemContext = activityThread.getDeclaredMethod("getSystemContext");
                getSystemContext.setAccessible(true);
                Object systemContext = getSystemContext.invoke(thread);
                if (systemContext instanceof Context) {
                    return (Context) systemContext;
                }
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    // ---------------------------------------------------------------------------------------
    // Settings: restore third-party credential provider visibility and selection on HyperOS.
    // Settings hooks adapted from KeyFill (https://github.com/zrmugua/keyfill, Apache-2.0).
    // ---------------------------------------------------------------------------------------

    private void hookSettingsHooks(ClassLoader loader) {
        try {
            hookCombinedProviderFilter(loader);
            log(Log.INFO, TAG, "Settings credential provider filter hook ready");
        } catch (Throwable tr) {
            log(Log.WARN, TAG, "Settings filter hook unavailable: " + tr);
        }
        try {
            hookDefaultCombinedPicker(loader);
            log(Log.INFO, TAG, "Settings default picker hook ready");
        } catch (Throwable tr) {
            log(Log.WARN, TAG, "Settings picker hook unavailable: " + tr);
        }
        try {
            hookProviderSettingsClick(loader);
            log(Log.INFO, TAG, "Settings provider details click hook ready");
        } catch (Throwable tr) {
            log(Log.WARN, TAG, "Settings provider click hook unavailable: " + tr);
        }
        try {
            hookCombiPreferenceSwitchFallback(loader);
            log(Log.INFO, TAG, "Settings switch fallback hook ready");
        } catch (Throwable tr) {
            log(Log.WARN, TAG, "Settings switch fallback unavailable: " + tr);
        }
    }

    private void hookCombinedProviderFilter(ClassLoader loader) throws ReflectiveOperationException {
        Class<?> controllerClass = Class.forName(
                "com.android.settings.applications.credentials.DefaultCombinedPreferenceController",
                false, loader);
        Class<?> credManClass = Class.forName("android.credentials.CredentialManager", false, loader);
        Method target = controllerClass.getDeclaredMethod("getCombinedProviderInfos", credManClass, int.class);
        Method getServices = credManClass.getMethod("getCredentialProviderServices", int.class, int.class);
        target.setAccessible(true);
        deoptimizeQuietly(target);
        deoptimizeByName(loader,
                "com.android.settings.applications.credentials.DefaultCombinedPreferenceController", "getAllProviders");
        deoptimizeByName(loader,
                "com.android.settings.applications.credentials.DefaultCombinedPicker", "getAllProviders");
        deoptimizeByName(loader,
                "com.android.settings.applications.credentials.CredentialManagerPreferenceController", "update");
        deoptimizeByName(loader,
                "com.android.settings.applications.credentials.CredentialManagerPreferenceController", "updateFromExternal");
        hook(target).intercept(chain -> {
            Object credMan = chain.getArg(0);
            Object userIdObj = chain.getArg(1);
            if (credMan != null && userIdObj instanceof Integer) {
                try {
                    Object list = getServices.invoke(credMan, userIdObj, PROVIDER_FILTER_USER_PROVIDERS_ONLY);
                    if (list instanceof List) {
                        return list;
                    }
                } catch (ReflectiveOperationException | RuntimeException ignored) {
                    // Fall back to original implementation if framework method differs.
                }
            }
            return chain.proceed();
        });
    }

    private void hookDefaultCombinedPicker(ClassLoader loader) throws ReflectiveOperationException {
        Class<?> pickerClass = Class.forName(
                "com.android.settings.applications.credentials.DefaultCombinedPicker", false, loader);
        Class<?> combinedInfoClass = Class.forName(
                "com.android.settings.applications.credentials.CombinedProviderInfo", false, loader);
        Method setDefaultKey = pickerClass.getDeclaredMethod("setDefaultKey", String.class);
        Method getUser = findMethodInHierarchy(pickerClass, "getUser");
        Method getAllProviders = findMethodInHierarchy(pickerClass, "getAllProviders", int.class);
        Method setProviders = findMethodInHierarchy(pickerClass, "setProviders", String.class, List.class);
        Method getActivity = findMethodInHierarchy(pickerClass, "getActivity");
        if (getUser == null || getAllProviders == null || setProviders == null) {
            throw new NoSuchMethodException("DefaultCombinedPicker helper methods not found");
        }
        Method getAppInfo = combinedInfoClass.getMethod("getApplicationInfo");
        Method getCredInfos = combinedInfoClass.getMethod("getCredentialProviderInfos");
        Method getAutofillInfo = combinedInfoClass.getMethod("getAutofillServiceInfo");
        Method getCredServiceInfo = Class.forName("android.credentials.CredentialProviderInfo", false, loader)
                .getMethod("getServiceInfo");
        Method getAutofillServiceInfo = Class.forName("android.service.autofill.AutofillServiceInfo", false, loader)
                .getMethod("getServiceInfo");

        setDefaultKey.setAccessible(true);
        getUser.setAccessible(true);
        getAllProviders.setAccessible(true);
        setProviders.setAccessible(true);
        deoptimizeQuietly(setDefaultKey);

        hook(setDefaultKey).intercept(chain -> {
            Object picker = chain.getThisObject();
            String key = chain.getArg(0) instanceof String ? (String) chain.getArg(0) : null;
            if (picker == null) {
                return chain.proceed();
            }
            try {
                int userId = (Integer) getUser.invoke(picker);
                Object providersObj = getAllProviders.invoke(picker, userId);
                if (!(providersObj instanceof List)) {
                    return chain.proceed();
                }
                List<?> providers = (List<?>) providersObj;
                Object matched = null;
                for (Object item : providers) {
                    if (item == null) {
                        continue;
                    }
                    Object appInfo = getAppInfo.invoke(item);
                    if (appInfo instanceof ApplicationInfo
                            && ((ApplicationInfo) appInfo).packageName != null
                            && ((ApplicationInfo) appInfo).packageName.equals(key)) {
                        matched = item;
                        break;
                    }
                }
                if (matched == null) {
                    setProviders.invoke(picker, null, Collections.emptyList());
                } else {
                    List<String> credComponents = new ArrayList<>();
                    Object credListObj = getCredInfos.invoke(matched);
                    if (credListObj instanceof List) {
                        for (Object credInfo : (List<?>) credListObj) {
                            if (credInfo == null) {
                                continue;
                            }
                            Object si = getCredServiceInfo.invoke(credInfo);
                            if (si instanceof ServiceInfo) {
                                credComponents.add(flattenServiceComponent((ServiceInfo) si));
                            }
                        }
                    }
                    String autofillComponent = null;
                    Object afObj = getAutofillInfo.invoke(matched);
                    if (afObj != null) {
                        Object si = getAutofillServiceInfo.invoke(afObj);
                        if (si instanceof ServiceInfo) {
                            autofillComponent = flattenServiceComponent((ServiceInfo) si);
                        }
                    }
                    setProviders.invoke(picker, autofillComponent, credComponents);
                }
                if (getActivity != null) {
                    Object activityObj = getActivity.invoke(picker);
                    if (activityObj instanceof Activity) {
                        Activity activity = (Activity) activityObj;
                        Intent intent = activity.getIntent();
                        String requestedPkg = intent == null ? null : intent.getStringExtra("package_name");
                        if (requestedPkg != null) {
                            activity.setResult(key != null && key.startsWith(requestedPkg)
                                    ? Activity.RESULT_OK : Activity.RESULT_CANCELED);
                            activity.finish();
                        }
                    }
                }
                return true;
            } catch (ReflectiveOperationException | RuntimeException failure) {
                log(Log.WARN, TAG, "setDefaultKey fallback to original: " + failure);
                return chain.proceed();
            }
        });
    }

    private void hookProviderSettingsClick(ClassLoader loader) throws ReflectiveOperationException {
        Class<?> controllerClass = Class.forName(
                "com.android.settings.applications.credentials.CredentialManagerPreferenceController",
                false, loader);
        Class<?> listenerInterface = Class.forName(
                "com.android.settings.applications.credentials.CredentialManagerPreferenceController$CombiPreference$OnCombiPreferenceClickListener",
                false, loader);
        Class<?> combinedInfoClass = Class.forName(
                "com.android.settings.applications.credentials.CombinedProviderInfo", false, loader);
        Method launchSettings = findLaunchSettingsMethod(combinedInfoClass);
        Method getUser = findMethodInHierarchy(controllerClass, "getUser");
        Field contextField = findFieldInHierarchy(controllerClass, "mContext");
        if (launchSettings == null || getUser == null || contextField == null) {
            return;
        }
        launchSettings.setAccessible(true);
        getUser.setAccessible(true);
        contextField.setAccessible(true);

        List<Class<?>> candidates = new ArrayList<>();
        Collections.addAll(candidates, controllerClass.getDeclaredClasses());
        for (int index = 1; index <= 8; index++) {
            try {
                Class<?> anon = Class.forName(controllerClass.getName() + "$" + index, false, loader);
                if (!candidates.contains(anon)) {
                    candidates.add(anon);
                }
            } catch (ClassNotFoundException ignored) {
                break;
            }
        }

        int hooked = 0;
        for (Class<?> inner : candidates) {
            if (!listenerInterface.isAssignableFrom(inner) || inner.isInterface()) {
                continue;
            }
            Method onLeftSideClicked;
            try {
                onLeftSideClicked = inner.getDeclaredMethod("onLeftSideClicked");
            } catch (NoSuchMethodException ignored) {
                continue;
            }
            Field outerField = findFieldOfType(inner, controllerClass);
            Field pkgField = findNamedOrTypedField(inner, "val$packageName", String.class);
            Field actField = findNamedOrTypedField(inner, "val$settingsActivity", CharSequence.class);
            if (outerField == null || pkgField == null || actField == null) {
                continue;
            }
            onLeftSideClicked.setAccessible(true);
            deoptimizeQuietly(onLeftSideClicked);
            hook(onLeftSideClicked).intercept(chain -> {
                Object listener = chain.getThisObject();
                if (listener != null) {
                    try {
                        Object outer = outerField.get(listener);
                        if (outer != null) {
                            Object ctx = contextField.get(outer);
                            CharSequence pkg = (CharSequence) pkgField.get(listener);
                            CharSequence settingsAct = (CharSequence) actField.get(listener);
                            int userId = (Integer) getUser.invoke(outer);
                            if (ctx instanceof Context && !TextUtils.isEmpty(pkg)) {
                                launchSettings.invoke(null, ctx, pkg, settingsAct, userId);
                                return null;
                            }
                        }
                    } catch (ReflectiveOperationException | RuntimeException ignored) {
                        // Fall through to original behavior.
                    }
                }
                return chain.proceed();
            });
            hooked++;
        }
        if (hooked == 0) {
            throw new NoSuchMethodException("OnCombiPreferenceClickListener implementation not found");
        }
    }

    private void hookCombiPreferenceSwitchFallback(ClassLoader loader) throws ReflectiveOperationException {
        Class<?> combiClass = Class.forName(
                "com.android.settings.applications.credentials.CredentialManagerPreferenceController$CombiPreference",
                false, loader);
        Class<?> holderClass = Class.forName("androidx.preference.PreferenceViewHolder", false, loader);
        Method onBind = combiClass.getDeclaredMethod("onBindViewHolder", holderClass);
        Field switchField = accessibleField(combiClass, "mSwitch");
        Field checkedField = accessibleField(combiClass, "mChecked");
        Field listenerField = accessibleField(combiClass, "mListener");
        Field itemViewField = findFieldInHierarchy(holderClass, "itemView");
        Class<?> idClass = Class.forName("com.android.settingslib.R$id", false, loader);
        int switchWidgetId = accessibleField(idClass, "switchWidget").getInt(null);
        Method updateDesc = null;
        try {
            updateDesc = combiClass.getDeclaredMethod("maybeUpdateContentDescription");
            updateDesc.setAccessible(true);
        } catch (NoSuchMethodException ignored) {
        }
        Method finalUpdateDesc = updateDesc;

        onBind.setAccessible(true);
        hook(onBind).intercept(chain -> {
            Object result = chain.proceed();
            Object pref = chain.getThisObject();
            Object holder = chain.getArg(0);
            if (pref == null || holder == null || itemViewField == null) {
                return result;
            }
            try {
                if (switchField.get(pref) != null) {
                    return result;
                }
                Object itemViewObj = itemViewField.get(holder);
                if (!(itemViewObj instanceof View)) {
                    return result;
                }
                View itemView = (View) itemViewObj;
                View candidate = itemView.findViewById(switchWidgetId);
                if (candidate instanceof CompoundButton) {
                    CompoundButton switchView = (CompoundButton) candidate;
                    switchView.setChecked(checkedField.getBoolean(pref));
                    Object listener = listenerField.get(pref);
                    if (listener instanceof CompoundButton.OnCheckedChangeListener) {
                        switchView.setOnCheckedChangeListener((CompoundButton.OnCheckedChangeListener) listener);
                    }
                    switchField.set(pref, switchView);
                    if (finalUpdateDesc != null) {
                        finalUpdateDesc.invoke(pref);
                    }
                }
            } catch (ReflectiveOperationException | RuntimeException ignored) {
                // Leave original binding untouched.
            }
            return result;
        });
    }

    private static Method findLaunchSettingsMethod(Class<?> combinedInfoClass) {
        for (Method method : combinedInfoClass.getDeclaredMethods()) {
            if (!"launchSettingsActivityIntent".equals(method.getName())
                    || !java.lang.reflect.Modifier.isStatic(method.getModifiers())) {
                continue;
            }
            Class<?>[] params = method.getParameterTypes();
            if (params.length == 4
                    && params[0] == Context.class
                    && params[1] == CharSequence.class
                    && params[2] == CharSequence.class
                    && params[3] == int.class) {
                return method;
            }
        }
        return null;
    }

    private static Field findFieldInHierarchy(Class<?> type, String name) {
        Class<?> current = type;
        while (current != null && current != Object.class) {
            try {
                Field field = current.getDeclaredField(name);
                field.setAccessible(true);
                return field;
            } catch (NoSuchFieldException ignored) {
                current = current.getSuperclass();
            }
        }
        return null;
    }

    private static Field findFieldOfType(Class<?> owner, Class<?> fieldType) {
        for (Field field : owner.getDeclaredFields()) {
            if (field.getType() == fieldType) {
                field.setAccessible(true);
                return field;
            }
        }
        return null;
    }

    private static Field findNamedOrTypedField(Class<?> owner, String preferredName, Class<?> fieldType) {
        try {
            Field exact = owner.getDeclaredField(preferredName);
            exact.setAccessible(true);
            return exact;
        } catch (NoSuchFieldException ignored) {
            for (Field field : owner.getDeclaredFields()) {
                if (field.getType() == fieldType) {
                    field.setAccessible(true);
                    return field;
                }
            }
            return null;
        }
    }

    // ---------------------------------------------------------------------------------------
    // SecurityCenter: stop HyperOS from silently rewriting credential settings back to Xiaomi.
    // ---------------------------------------------------------------------------------------

    private void hookCredentialWriteGuard() throws NoSuchMethodException {
        Method putString = Settings.Secure.class.getDeclaredMethod(
                "putString", android.content.ContentResolver.class, String.class, String.class);
        Method putStringForUser = Settings.Secure.class.getDeclaredMethod(
                "putStringForUser", android.content.ContentResolver.class, String.class, String.class, int.class);

        hook(putString).intercept(chain -> shouldBlockSecurityCenterWrite(chain.getArg(1), chain.getArg(2))
                ? Boolean.TRUE : chain.proceed());
        hook(putStringForUser).intercept(chain -> shouldBlockSecurityCenterWrite(chain.getArg(1), chain.getArg(2))
                ? Boolean.TRUE : chain.proceed());
    }

    private boolean shouldBlockSecurityCenterWrite(Object keyObj, Object valueObj) {
        if (!(keyObj instanceof String)) {
            return false;
        }
        String key = (String) keyObj;
        boolean relevant = false;
        for (String candidate : CREDENTIAL_SETTING_KEYS) {
            if (candidate.equals(key)) {
                relevant = true;
                break;
            }
        }
        if (!relevant) {
            return false;
        }
        String value = valueObj instanceof String ? (String) valueObj : "";
        if (value.contains(MIUI_PASSWORDS_PACKAGE) || value.contains(MIUI_CONTENT_CATCHER_PACKAGE)) {
            log(Log.INFO, TAG, "blocked credential setting reset of " + key);
            return true;
        }
        return false;
    }

    // ---------------------------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------------------------

    private static boolean isHyperOs() {
        return !readSystemProperty(HYPEROS_PROP).isEmpty() || !readSystemProperty(MIUI_PROP).isEmpty();
    }

    private static String readSystemProperty(String key) {
        try {
            Class<?> props = Class.forName("android.os.SystemProperties");
            Method get = props.getDeclaredMethod("get", String.class);
            get.setAccessible(true);
            Object value = get.invoke(null, key);
            return value instanceof String ? (String) value : "";
        } catch (Throwable ignored) {
            return "";
        }
    }

    private static boolean isGmsHybridServiceAvailable(Context context) {
        ComponentName component = ComponentName.unflattenFromString(GMS_HYBRID_SERVICE);
        if (component == null) {
            return false;
        }
        try {
            PackageManager pm = context.getPackageManager();
            ServiceInfo info = pm.getServiceInfo(component, PackageManager.ComponentInfoFlags.of(0L));
            return isComponentEnabled(pm, component, info.enabled);
        } catch (PackageManager.NameNotFoundException ignored) {
            return false;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static ComponentName resolveEnabledGmsChooser(Context context) {
        ComponentName component = ComponentName.unflattenFromString(GMS_CHOOSER_COMPONENT);
        if (component == null) {
            return null;
        }
        PackageManager pm = context.getPackageManager();
        ActivityInfo info;
        try {
            info = pm.getActivityInfo(component, PackageManager.ComponentInfoFlags.of(0L));
        } catch (PackageManager.NameNotFoundException ignored) {
            return null;
        } catch (Throwable ignored) {
            return null;
        }
        if (info == null || !info.exported) {
            return null;
        }
        return isComponentEnabled(pm, component, info.enabled) ? component : null;
    }

    private static boolean isComponentEnabled(PackageManager pm, ComponentName component, boolean manifestEnabled) {
        int state = pm.getComponentEnabledSetting(component);
        if (state == PackageManager.COMPONENT_ENABLED_STATE_ENABLED) {
            return true;
        }
        if (state == PackageManager.COMPONENT_ENABLED_STATE_DISABLED
                || state == PackageManager.COMPONENT_ENABLED_STATE_DISABLED_USER
                || state == PackageManager.COMPONENT_ENABLED_STATE_DISABLED_UNTIL_USED) {
            return false;
        }
        return manifestEnabled;
    }

    private static String flattenServiceComponent(ServiceInfo serviceInfo) {
        return new ComponentName(serviceInfo.packageName, serviceInfo.name).flattenToString();
    }

    private static Method findMethodInHierarchy(Class<?> type, String name, Class<?>... params) {
        Class<?> current = type;
        while (current != null && current != Object.class) {
            try {
                Method method = current.getDeclaredMethod(name, params);
                method.setAccessible(true);
                return method;
            } catch (NoSuchMethodException ignored) {
                current = current.getSuperclass();
            }
        }
        return null;
    }

    private static Object findEnumConstant(Class<?> enumClass, String name) {
        Object[] constants = enumClass.getEnumConstants();
        if (constants == null) {
            return null;
        }
        for (Object constant : constants) {
            if (constant instanceof Enum && name.equals(((Enum<?>) constant).name())) {
                return constant;
            }
        }
        return null;
    }

    private static Field accessibleField(Class<?> type, String name) throws NoSuchFieldException {
        Class<?> current = type;
        while (current != null && current != Object.class) {
            try {
                Field field = current.getDeclaredField(name);
                field.setAccessible(true);
                return field;
            } catch (NoSuchFieldException ignored) {
                current = current.getSuperclass();
            }
        }
        throw new NoSuchFieldException(type.getName() + "#" + name);
    }

    private void deoptimizeQuietly(java.lang.reflect.Executable executable) {
        try {
            deoptimize(executable);
        } catch (Throwable ignored) {
        }
    }

    private void deoptimizeByName(ClassLoader loader, String className, String methodName) {
        try {
            Class<?> clazz = Class.forName(className, false, loader);
            for (Method method : clazz.getDeclaredMethods()) {
                if (methodName.equals(method.getName())) {
                    deoptimizeQuietly(method);
                }
            }
        } catch (Throwable ignored) {
        }
    }

    private static final class TrustedBrowser {
        final String packageName;
        final SigningInfo signingInfo;

        TrustedBrowser(String packageName, SigningInfo signingInfo) {
            this.packageName = packageName;
            this.signingInfo = signingInfo;
        }
    }
}
