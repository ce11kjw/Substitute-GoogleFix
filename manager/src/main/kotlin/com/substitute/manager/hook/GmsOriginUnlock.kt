package com.substitute.manager.hook

import android.content.pm.SigningInfo
import android.text.TextUtils
import android.util.Log
import io.github.libxposed.api.XposedModule
import org.luckypray.dexkit.DexKitBridge
import org.luckypray.dexkit.query.FindMethod
import org.luckypray.dexkit.query.matchers.MethodMatcher
import java.lang.reflect.Constructor
import java.lang.reflect.Method
import java.util.Collections
import java.util.WeakHashMap

/**
 * Dynamically locates Google Play services' origin allowlist resolver (stable JSON keys
 * privilegedAllowlist / apps / cert_fingerprint_sha256) and short-circuits it with the
 * origin captured from the calling-app holder. Removes GPM's trusted-browser allowlist
 * check for every app that asserts a web origin, without impersonating a browser.
 */
internal object GmsOriginUnlock {

    private const val TAG = "SubstituteHook"
    private const val ALLOWLIST_PARAM = "privilegedAllowlist"
    private const val ALLOWLIST_APPS = "apps"
    private const val ALLOWLIST_CERT = "cert_fingerprint_sha256"

    private val captured = Collections.synchronizedMap(WeakHashMap<Any, Holder>())

    @Volatile
    var installed: Boolean = false
        private set

    fun isInstalled(): Boolean = installed

    private data class Holder(
        val packageName: String?,
        val signingInfo: SigningInfo?,
        val origin: String?
    )

    fun install(module: XposedModule, loader: ClassLoader, apkPath: String): Boolean {
        if (installed) return true
        return try {
            System.loadLibrary("dexkit")
            val resolveOrigin: Method
            DexKitBridge.create(apkPath).use { bridge ->
                val candidates = bridge.findMethod(
                    FindMethod.create().matcher(
                        MethodMatcher.create()
                            .returnType(String::class.java)
                            .paramTypes(String::class.java)
                            .usingStrings(ALLOWLIST_PARAM, ALLOWLIST_APPS, ALLOWLIST_CERT)
                    )
                )
                if (candidates.size != 1) {
                    module.log(
                        Log.WARN, TAG,
                        "DexKit origin resolver candidates=${candidates.size}, allowlist unlock skipped"
                    )
                    return false
                }
                resolveOrigin = candidates.single().getMethodInstance(loader).apply { isAccessible = true }
            }
            val holderClass = resolveOrigin.declaringClass
            val originCtor: Constructor<*>? = holderClass.declaredConstructors.firstOrNull { ctor ->
                val params = ctor.parameterTypes
                params.size == 3 && params[0] == String::class.java && params[2] == String::class.java
            }?.apply { isAccessible = true }
            if (originCtor == null) {
                module.log(Log.WARN, TAG, "origin holder constructor not found, allowlist unlock skipped")
                return false
            }

            module.hook(originCtor).intercept { chain ->
                val result = chain.proceed()
                val self = chain.getThisObject()
                val pkg = chain.getArg(0) as? String
                val signing = chain.getArg(1) as? SigningInfo
                val origin = chain.getArg(2) as? String
                if (self != null && !TextUtils.isEmpty(origin)) {
                    captured[self] = Holder(pkg, signing, origin)
                }
                result
            }
            module.hook(resolveOrigin).intercept { chain ->
                val self = chain.getThisObject()
                val holder = if (self != null) captured[self] else null
                if (holder != null
                    && !TextUtils.isEmpty(holder.origin)
                    && SubstituteHook.isOriginAllowed(holder.packageName, holder.signingInfo)
                ) {
                    holder.origin
                } else {
                    chain.proceed()
                }
            }
            installed = true
            module.log(Log.INFO, TAG, "GMS origin allowlist unlock installed via DexKit")
            true
        } catch (tr: Throwable) {
            module.log(Log.WARN, TAG, "GMS origin allowlist unlock unavailable: $tr")
            false
        }
    }
}
