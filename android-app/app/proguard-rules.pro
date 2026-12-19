# Kotlinx Serialization
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.AnnotationsKt
-keepclassmembers class kotlinx.serialization.json.** {
    *** Companion;
}
-keepclasseswithmembers class kotlinx.serialization.json.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class com.openfreevpn.app.data.model.**$$serializer { *; }
-keepclassmembers class com.openfreevpn.app.data.model.** {
    *** Companion;
}
-keepclasseswithmembers class com.openfreevpn.app.data.model.** {
    kotlinx.serialization.KSerializer serializer(...);
}

# Sing-box libbox (bundled in app/libs/libbox.aar)
-keep class io.nekohasekai.libbox.** { *; }
-dontwarn io.nekohasekai.libbox.**
-keep class go.** { *; }
-dontwarn go.**

# Room
-keep class * extends androidx.room.RoomDatabase
-dontwarn androidx.room.paging.**
