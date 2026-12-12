# Keep JNI boundary class and all native entrypoints linked by libfreedom.so
-keep class com.freedom.network.Native { *; }

# Strip all android.util.Log debug/verbose/info/warn calls from release bytecode (OWASP MASVS 2026)
-assumenosideeffects class android.util.Log {
    public static boolean isLoggable(java.lang.String, int);
    public static int v(...);
    public static int d(...);
    public static int i(...);
    public static int w(...);
    public static int wtf(...);
}

# Suppress optional compile-only annotation warnings from Tink / AndroidX in R8 Full Mode
-dontwarn com.google.errorprone.annotations.**
-dontwarn javax.annotation.**
-dontwarn org.conscrypt.**
-dontwarn org.bouncycastle.**
-dontwarn org.openjsse.**

# Xray gomobile bridge, reached by reflection from XrayEngine
-keep class fxcore.** { *; }
-keep class go.** { *; }
