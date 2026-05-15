# ZeroIntent ProGuard Rules

# Keep model classes (used by Gson serialization)
-keep class com.umeshsoni.zerointent.model.** { *; }

# Keep Retrofit interfaces
-keep,allowobfuscation interface com.umeshsoni.zerointent.network.BridgeApiService

# Gson
-keepattributes Signature
-keepattributes *Annotation*
-keep class com.google.gson.** { *; }

# OkHttp
-dontwarn okhttp3.**
-dontwarn okio.**

# Retrofit
-dontwarn retrofit2.**
-keep class retrofit2.** { *; }
