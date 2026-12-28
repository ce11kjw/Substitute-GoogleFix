-keepclassmembers class * implements android.os.Parcelable {
    public static final ** CREATOR;
}

# Keep Shizuku UserService entry point and AIDL
-keep class com.substitute.manager.privilege.CommandUserService { *; }
-keep class com.substitute.manager.privilege.ICommandService { *; }
-keep class com.substitute.manager.privilege.ICommandService$Stub { *; }
-keep class rikka.shizuku.** { *; }
-keep class moe.shizuku.** { *; }

# Keep the optional LSPosed entry point referenced from META-INF/xposed/java_init.list
-keep class com.substitute.manager.hook.** { *; }

-keepattributes SourceFile,LineNumberTable
-renamesourcefileattribute SourceFile

-dontwarn androidx.window.extensions.**
-dontwarn androidx.window.area.**
-dontwarn androidx.window.reflection.**
-dontwarn androidx.window.core.util.function.**
