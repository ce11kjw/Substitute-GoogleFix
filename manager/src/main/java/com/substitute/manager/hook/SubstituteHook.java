package com.substitute.manager.hook;

import android.content.ComponentName;
import android.content.Context;
import android.content.pm.ActivityInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.content.pm.SigningInfo;
import android.provider.Settings;
import android.text.TextUtils;
import android.util.Log;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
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
    private static final String TRUSTED_BROWSER_PACKAGE = "com.android.chrome";

    private static final String SECURITY_CENTER_PACKAGE = "com.miui.securitycenter";
    private static final String SETTINGS_PACKAGE = "com.android.settings";
    private static final String MIUI_PASSWORDS_PACKAGE = "com.miui.passwords";
    private static final String MIUI_CONTENT_CATCHER_PACKAGE = "com.miui.contentcatcher";

    /** Telegram fork whose asserted web origin GPM otherwise refuses (not on its privileged allowlist). */
    private static final String NAGRAMX_PACKAGE = "fork.risin42.nagramx";
    private static final String NAGRAMX_CERT_SHA256 =
            "1A:05:A2:30:B7:D3:C4:70:3C:79:A5:BA:F8:72:39:61:12:66:9C:4D:71:64:74:BE:6F:9E:82:47:A5:4C:45:63";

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

    @Override
    public void onModuleLoaded(XposedModuleInterface.ModuleLoadedParam param) {
        log(Log.INFO, TAG, "loaded in process " + param.getProcessName());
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
    }

    @Override
    public void onPackageReady(XposedModuleInterface.PackageReadyParam param) {
        if (!param.isFirstPackage()) {
            return;
        }
        String packageName = param.getPackageName();
        try {
            if (GMS_PACKAGE.equals(packageName)) {
                hookGmsCallingAppInfo(param.getClassLoader());
                log(Log.INFO, TAG, "GMS CallingAppInfo origin hook ready");
            } else if (SECURITY_CENTER_PACKAGE.equals(packageName)
                    || SETTINGS_PACKAGE.equals(packageName)) {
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
                String origin = original.getOrigin();
                String callingPackage = original.getPackageName();
                if (TextUtils.isEmpty(origin) || !shouldSpoofCallingApp(original)) {
                    return result;
                }
                TrustedBrowser browser = resolveTrustedBrowser();
                if (browser == null) {
                    log(Log.WARN, TAG, "no trusted browser available to impersonate");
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
     * Only the exact NagramX package signed by the known key is impersonated. Matching by
     * substring or package name alone would let any app whose package contains "telegram"
     * borrow Chrome's privileged-caller status and bypass GPM's origin allowlist.
     */
    private static boolean shouldSpoofCallingApp(android.service.credentials.CallingAppInfo info) {
        String packageName = info.getPackageName();
        if (!NAGRAMX_PACKAGE.equals(packageName)) {
            return false;
        }
        String fingerprint = certificateSha256(info.getSigningInfo());
        if (fingerprint == null) {
            return false;
        }
        return NAGRAMX_CERT_SHA256.equalsIgnoreCase(fingerprint);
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
