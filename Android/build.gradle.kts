// Freedom Network v1.0.0 — Android 11–17 (API 30–37), arm64-v8a ONLY, 16 KB ELF page aligned,
// 50 languages + RTL, play & direct distribution flavors, Jetpack Compose + Material 3,
// Proto DataStore + Tink StreamingAead, R8 Full Mode, v2+v3+v4 Release Signing.
import java.io.File
import java.util.Properties
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

val nativeDir: Directory = rootProject.layout.projectDirectory.dir("Native")
val jniOut = layout.buildDirectory.dir("generated/jniLibs")

// Load local gitignored keystore.properties if present, with environment variable fallback for CI.
val keystoreProps = Properties().apply {
    val f = rootProject.file("keystore.properties")
    if (f.isFile) f.inputStream().use { load(it) }
}
fun signingProp(propKey: String, envKey: String): String? =
    keystoreProps.getProperty(propKey)?.takeIf { it.isNotBlank() }
        ?: System.getenv(envKey)?.takeIf { it.isNotBlank() }

val customAppId: String =
    providers.gradleProperty("freedomAppId").orNull?.takeIf { it.isNotBlank() }
        ?: System.getenv("FREEDOM_APP_ID")?.takeIf { it.isNotBlank() }
        ?: "com.freedom.network"

android {
    namespace = "com.freedom.network"
    compileSdk = 37
    ndkVersion = "30.0.16248370"

    defaultConfig {
        applicationId = customAppId
        minSdk = 30
        targetSdk = 37
        versionCode = 1
        versionName = "1.0.0"
        ndk {
            // Production 64-bit ARM only (armeabi-v7a, x86, x86_64 removed).
            abiFilters += "arm64-v8a"
            // Export FULL native debug symbols ZIP for Google Play Console crash symbolication.
            debugSymbolLevel = "FULL"
        }
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    sourceSets {
        named("main") {
            manifest.srcFile("Source/Main/AndroidManifest.xml")
            kotlin.directories.clear()
            kotlin.directories += "Source/Main/Kotlin"
            java.directories.clear()
            res.directories.clear()
            res.directories += "Source/Main/Resources"
            baselineProfiles.directories += "Source/Main/BaselineProfiles"
            assets.directories.clear()
            resources.directories.clear()
            jniLibs.directories.clear()
            jniLibs.directories += jniOut.get().asFile.absolutePath
        }
        named("test") {
            kotlin.directories.clear()
            kotlin.directories += "Source/Test/Kotlin"
            java.directories.clear()
        }
    }

    // Release signing material is never committed: loaded from local keystore.properties or env vars.
    val ksPath = signingProp("storeFile", "FREEDOM_KEYSTORE")
    if (ksPath != null) {
        val ksFile = rootProject.file(ksPath)
        if (ksFile.isFile) {
            signingConfigs.create("release") {
                storeFile = ksFile
                storePassword = signingProp("storePassword", "FREEDOM_KEYSTORE_PASSWORD")
                keyAlias = signingProp("keyAlias", "FREEDOM_KEY_ALIAS")
                keyPassword = signingProp("keyPassword", "FREEDOM_KEY_PASSWORD")
                enableV1Signing = false
                enableV2Signing = true
                enableV3Signing = true
                enableV4Signing = true
            }
        }
    }

    // CI keeps one debug key between runs and points Gradle at it, so test builds keep one SHA-1.
    System.getenv("FREEDOM_DEBUG_KEYSTORE")?.takeIf { it.isNotBlank() }?.let { path ->
        signingConfigs.named("debug") {
            storeFile = file(path)
            storePassword = "android"
            keyAlias = "androiddebugkey"
            keyPassword = "android"
        }
    }

    buildTypes {
        named("debug") {
            // When the release key is available (local keystore.properties or CI secrets), sign test
            // builds with it too, so Google Sign-In sees the SHA-1 registered in Google Cloud.
            // Otherwise the standard debug key is used (CI keeps it stable between runs).
            signingConfigs.findByName("release")?.let { signingConfig = it }
        }
        named("release") {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            signingConfig = signingConfigs.findByName("release") ?: signingConfigs.getByName("debug")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    packaging {
        jniLibs {
            useLegacyPackaging = false // stored uncompressed, 16 KB page-aligned, mapped in place
        }
        resources {
            excludes += setOf(
                "/META-INF/{AL2.0,LGPL2.1}",
                "/META-INF/LICENSE*",
                "/META-INF/NOTICE*",
            )
        }
    }

    dependenciesInfo {
        includeInApk = false // no dependency metadata blob in the APK
        includeInBundle = false
    }

    bundle {
        language {
            // Keep all 50 languages bundled so the in-app Language Picker works immediately offline.
            enableSplit = false
        }
    }

    lint {
        abortOnError = true
        checkReleaseBuilds = true
        warningsAsErrors = true
        disable += setOf(
            "SetTextI18n",
            "ChromeOsAbiSupport", // arm64-v8a is the only production ABI
            "AndroidGradlePluginVersion", "GradleDependency", "NewerVersionAvailable",
            "InlinedApi", // API 33/34+ calls are guarded by SDK_INT
            "ObsoleteSdkInt",
            "ForegroundServicePermission", // systemExempted VPN service
            "ObsoleteLintCustomCheck", // third-party AndroidX lifecycle lint.jar vs AGP 9.5.1
        )
    }
}

kotlin {
    compilerOptions { jvmTarget.set(JvmTarget.JVM_17) }
}

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2025.05.00")
    implementation(composeBom)
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.animation:animation")
    implementation("androidx.compose.runtime:runtime")
    implementation("androidx.activity:activity-compose:1.10.1")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.9.0")
    // Fold and hinge positions for foldables (book and tabletop postures).
    implementation("androidx.window:window:1.4.0")
    // Applies the baseline profiles (ours and Compose's) on installs outside the Play Store too.
    implementation("androidx.profileinstaller:profileinstaller:1.4.1")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")

    // OWASP MASVS 2026 encrypted storage: Jetpack Proto DataStore + Google Tink StreamingAead
    implementation("androidx.datastore:datastore:1.1.7")
    implementation("com.google.crypto.tink:tink-android:1.16.0")

    // Google Play Billing Library v9 (Freedom Pro, $2.99 a month base price, local prices from Play)
    implementation("com.android.billingclient:billing-ktx:9.1.0")

    // Modern Sign in with Google (Android Credential Manager + Google Identity)
    implementation("androidx.fragment:fragment-ktx:1.8.6")
    implementation("androidx.credentials:credentials:1.5.0")
    implementation("androidx.credentials:credentials-play-services-auth:1.5.0")
    implementation("com.google.android.libraries.identity.googleid:googleid:1.1.1")

    // Google Play Integrity (standard requests): a signed statement at sign-in that this is the
    // real app from Play on a genuine device; only the server reads it.
    implementation("com.google.android.play:integrity:1.4.0")

    testImplementation("junit:junit:4.13.2")

    // Xray gomobile bridge (built by CI into Android/libs/fxcore.aar). Without it the app still
    // builds and XrayEngine falls back to freedom:// (it reaches the bridge by reflection).
    val fxcoreAar = file("libs/fxcore.aar")
    if (fxcoreAar.isFile) implementation(files(fxcoreAar))
}

// ---- Rust core for arm64-v8a ONLY, linked with NDK r28+ clang driver, 16 KB page aligned.
val cargoBuildAndroid = tasks.register<Exec>("cargoBuildAndroid") {
    group = "build"
    description = "Builds libfreedom.so for aarch64-linux-android with 16 KB ELF page alignment."
    mustRunAfter(":nativeFormatCheck", ":nativeLint", ":nativeTest", ":nativeBuildHost")
    val windowsHost = System.getProperty("os.name").startsWith("Windows")
    val hostTag = if (windowsHost) "windows-x86_64" else "linux-x86_64"
    val llvmBinDir = androidComponents.sdkComponents.ndkDirectory.map {
        it.dir("toolchains/llvm/prebuilt/$hostTag/bin").asFile.absolutePath
    }
    val linker = llvmBinDir.map {
        "$it/aarch64-linux-android30-clang" + if (windowsHost) ".cmd" else ""
    }
    val arTool = llvmBinDir.map {
        "$it/llvm-ar" + if (windowsHost) ".exe" else ""
    }
    val ranlibTool = llvmBinDir.map {
        "$it/llvm-ranlib" + if (windowsHost) ".exe" else ""
    }
    workingDir(nativeDir)
    inputs.property("linker", linker)
    doFirst {
        val cc = linker.get()
        val ar = arTool.get()
        val ranlib = ranlibTool.get()
        val binDir = llvmBinDir.get()
        val sep = File.pathSeparator
        val curPath = System.getenv("PATH").orEmpty()
        environment("PATH", if (curPath.isEmpty()) binDir else "$binDir$sep$curPath")
        environment("CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER", cc)
        environment("CC_aarch64_linux_android", cc)
        environment("AR_aarch64_linux_android", ar)
        environment("RANLIB_aarch64_linux_android", ranlib)
    }
    environment(
        "CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS",
        "-C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-Wl,-z,common-page-size=16384",
    )
    // Emit unstripped DWARF symbols for AGP extract*NativeDebugMetadata (Play Console debug symbols ZIP);
    // AGP's strip*DebugSymbols automatically strips libfreedom.so inside the packaged APK/AAB.
    environment("CARGO_PROFILE_RELEASE_DEBUG", "2")
    environment("CARGO_PROFILE_RELEASE_STRIP", "none")
    commandLine("cargo", "build", "--release", "--locked", "--target", "aarch64-linux-android")
}

val copyAndroidNative = tasks.register<Copy>("copyAndroidNative") {
    dependsOn(cargoBuildAndroid)
    from(nativeDir.file("target/aarch64-linux-android/release/libfreedom.so"))
    into(jniOut.map { it.dir("arm64-v8a") })
}

tasks.named("preBuild") {
    dependsOn(copyAndroidNative)
}
