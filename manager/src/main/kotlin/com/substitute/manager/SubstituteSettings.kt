package com.substitute.manager

import android.content.Context
import android.content.SharedPreferences
import androidx.core.content.edit
import com.substitute.manager.privilege.PrivilegeMode

data class CredentialBackup(
    val primary: String?,
    val enabled: String?,
    val autofill: String?
)

object SubstituteSettings {

    private const val PREF_NAME = "substitute_settings"
    const val KEY_THEME_MODE = "theme_mode"
    const val KEY_DYNAMIC_COLOR = "dynamic_color"
    const val KEY_PRIVILEGE_MODE = "privilege_mode"
    const val KEY_PASSKEY_COMPAT_MODE = "passkey_compat_mode"

    const val COMPAT_MODE_ALL = "all"
    const val COMPAT_MODE_STRICT = "strict"

    private const val KEY_BACKUP_EXISTS = "google_fix_backup_exists"
    private const val KEY_BACKUP_PRIMARY = "google_fix_backup_primary"
    private const val KEY_BACKUP_ENABLED = "google_fix_backup_enabled"
    private const val KEY_BACKUP_AUTOFILL = "google_fix_backup_autofill"

    private lateinit var preferences: SharedPreferences

    fun initialize(context: Context) {
        if (!::preferences.isInitialized) {
            preferences = context.applicationContext.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        }
    }

    fun getPreferences(): SharedPreferences = preferences

    fun getPrivilegeMode(): PrivilegeMode {
        return PrivilegeMode.fromValue(preferences.getString(KEY_PRIVILEGE_MODE, PrivilegeMode.AUTO.value))
    }

    fun setPrivilegeMode(mode: PrivilegeMode) {
        preferences.edit {
            putString(KEY_PRIVILEGE_MODE, mode.value)
        }
    }

    fun getPasskeyCompatMode(): String {
        return preferences.getString(KEY_PASSKEY_COMPAT_MODE, COMPAT_MODE_ALL) ?: COMPAT_MODE_ALL
    }

    fun setPasskeyCompatMode(mode: String) {
        preferences.edit {
            putString(KEY_PASSKEY_COMPAT_MODE, mode)
        }
    }

    fun saveCredentialBackup(primary: String?, enabled: String?, autofill: String?) {
        preferences.edit {
            putBoolean(KEY_BACKUP_EXISTS, true)
            putString(KEY_BACKUP_PRIMARY, primary.orEmpty())
            putString(KEY_BACKUP_ENABLED, enabled.orEmpty())
            putString(KEY_BACKUP_AUTOFILL, autofill.orEmpty())
        }
    }

    fun getCredentialBackup(): CredentialBackup? {
        if (!preferences.getBoolean(KEY_BACKUP_EXISTS, false)) return null
        return CredentialBackup(
            primary = preferences.getString(KEY_BACKUP_PRIMARY, null)?.takeIf { it.isNotBlank() },
            enabled = preferences.getString(KEY_BACKUP_ENABLED, null)?.takeIf { it.isNotBlank() },
            autofill = preferences.getString(KEY_BACKUP_AUTOFILL, null)?.takeIf { it.isNotBlank() }
        )
    }

    fun clearCredentialBackup() {
        preferences.edit {
            remove(KEY_BACKUP_EXISTS)
            remove(KEY_BACKUP_PRIMARY)
            remove(KEY_BACKUP_ENABLED)
            remove(KEY_BACKUP_AUTOFILL)
        }
    }
}
