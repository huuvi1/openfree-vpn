import java.util.Properties

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.kotlin.serialization)
    alias(libs.plugins.ksp)
}

android {
    namespace = "com.openfreevpn.app"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.huuvi.openfreevpn"
        minSdk = 26
        targetSdk = 35
        versionCode = 1
        versionName = "1.0.0"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        vectorDrawables {
            useSupportLibrary = true
        }

        // Default feed URL (replace with your own GitHub Raw / Pages URL after pushing)
        buildConfigField(
            "String",
            "DEFAULT_FEED_URL",
            "\"https://raw.githubusercontent.com/huuvi1/openfree-vpn/main/public/servers.json\""
        )

        // Oracle Singapore WireGuard VPS (non-secret public values + registration API key + TLS cert pin)
        buildConfigField(
            "String",
            "ORACLE_API_BASE_URL",
            "\"https://129.221.129.210:8443\""
        )
        buildConfigField(
            "String",
            "ORACLE_API_KEY",
            "\"45ff5fd85f73382915ddc97d5688c0d892444270ea5af555\""
        )
        buildConfigField(
            "String",
            "ORACLE_CERT_SHA256",
            "\"27:72:7D:3E:45:3C:D5:56:E7:0B:64:9F:5B:FE:47:69:48:5D:08:93:7F:49:9C:E0:1F:9D:96:9E:5E:EB:FA:E5\""
        )
        buildConfigField(
            "String",
            "ORACLE_WG_ENDPOINT",
            "\"129.221.129.210:51820\""
        )
        buildConfigField(
            "String",
            "ORACLE_WG_SERVER_PUBKEY",
            "\"PvonV4baZOBp+5f8wbP3elSnVvV/8WLgHtcfIjCraXg=\""
        )
    }

    // Optional release signing loaded from android-app/keystore.properties or environment variables.
    // Never commit *.jks / *.keystore / keystore.properties to Git.
    val keystorePropsFile = rootProject.file("keystore.properties")
    val keystoreProps = Properties().apply {
        if (keystorePropsFile.exists()) {
            keystorePropsFile.inputStream().use { load(it) }
        }
    }
    val releaseStorePath = keystoreProps.getProperty("storeFile") ?: System.getenv("KEYSTORE_FILE")
    val releaseStorePassword = keystoreProps.getProperty("storePassword") ?: System.getenv("KEYSTORE_PASSWORD")
    val releaseKeyAlias = keystoreProps.getProperty("keyAlias") ?: System.getenv("KEY_ALIAS")
    val releaseKeyPassword = keystoreProps.getProperty("keyPassword") ?: System.getenv("KEY_PASSWORD")
    val hasReleaseSigning = !releaseStorePath.isNullOrBlank() &&
        !releaseStorePassword.isNullOrBlank() &&
        !releaseKeyAlias.isNullOrBlank() &&
        !releaseKeyPassword.isNullOrBlank() &&
        file(releaseStorePath).exists()

    signingConfigs {
        if (hasReleaseSigning) {
            create("release") {
                storeFile = file(releaseStorePath!!)
                storePassword = releaseStorePassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            if (hasReleaseSigning) {
                signingConfig = signingConfigs.getByName("release")
            }
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
        debug {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    // Required for Google Play Android 15 16 KB memory page size compliance
    packaging {
        jniLibs {
            useLegacyPackaging = false
        }
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
}

dependencies {
    // Optional local native AAR/JAR libraries (drop libbox.aar into app/libs/)
    implementation(fileTree(mapOf("dir" to "libs", "include" to listOf("*.aar", "*.jar"))))

    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.activity.compose)
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.ui)
    implementation(libs.androidx.ui.graphics)
    implementation(libs.androidx.ui.tooling.preview)
    implementation(libs.androidx.material3)
    implementation(libs.androidx.material.icons.extended)
    implementation(libs.androidx.navigation.compose)

    implementation(libs.androidx.room.runtime)
    implementation(libs.androidx.room.ktx)
    ksp(libs.androidx.room.compiler)

    implementation(libs.androidx.datastore.preferences)
    implementation(libs.okhttp)
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.kotlinx.coroutines.android)

    testImplementation(libs.junit)
    debugImplementation(libs.androidx.ui.tooling)
}
