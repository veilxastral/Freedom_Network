// Freedom Network — Windows 10/11 x64 application module (Kotlin/JVM + JDK Swing + Rust DLL).
import java.net.HttpURLConnection
import java.net.URI
import java.security.MessageDigest
import java.util.zip.ZipInputStream

plugins {
    id("org.jetbrains.kotlin.jvm")
    application
}

version = "1.0.0"
base.archivesName.set("FreedomNetwork")

val nativeDir: Directory = rootProject.layout.projectDirectory.dir("Native")
val hostLibDir: String = nativeDir.dir("target/release").asFile.absolutePath
val isWindowsHost = System.getProperty("os.name").startsWith("Windows")

kotlin {
    jvmToolchain(21)
    sourceSets {
        named("main") { kotlin.setSrcDirs(listOf("Source/Main/Kotlin")) }
        named("test") { kotlin.setSrcDirs(listOf("Source/Test/Kotlin")) }
    }
}

sourceSets {
    named("main") {
        java.setSrcDirs(emptyList<String>())
        resources.setSrcDirs(listOf("Source/Main/Resources"))
    }
    named("test") {
        java.setSrcDirs(emptyList<String>())
        resources.setSrcDirs(emptyList<String>())
    }
}

application {
    mainClass.set("com.freedom.network.CoreKt")
    applicationName = "FreedomNetwork"
}

tasks.jar {
    manifest {
        attributes("Implementation-Title" to "Freedom Network", "Implementation-Version" to project.version, "Main-Class" to "com.freedom.network.CoreKt")
    }
}

tasks.named<JavaExec>("run") {
    dependsOn(":nativeBuildHost")
    jvmArgs("-Djava.library.path=$hostLibDir")
}

// Throwaway self-signed certificate for the loopback TLS tests. Generated at build time with the
// JDK keytool, never committed and never shipped; its password protects nothing.
val testKeystore = layout.buildDirectory.file("test/keystore.p12")
val testKeystorePassword = "freedom-test-only"
val generateTestKeystore = tasks.register<Exec>("generateTestKeystore") {
    val ks = testKeystore.get().asFile
    val keytool = File(System.getProperty("java.home"), "bin/keytool" + if (isWindowsHost) ".exe" else "").absolutePath
    outputs.file(ks)
    doFirst {
        ks.parentFile.mkdirs()
        ks.delete()
    }
    commandLine(
        keytool, "-genkeypair", "-alias", "svc", "-keyalg", "EC", "-groupname", "secp256r1", "-validity", "2",
        "-dname", "CN=svc.test", "-ext", "SAN=dns:svc.test,ip:127.0.0.1", "-storetype", "PKCS12",
        "-keystore", ks.absolutePath, "-storepass", testKeystorePassword, "-keypass", testKeystorePassword,
    )
}

// JVM-side tests run by a zero-dependency runner (no JUnit) against the real JNI boundary.
val coreTest = tasks.register<JavaExec>("coreTest") {
    group = "verification"
    description = "Runs the JVM/JNI test suite against the host build of the Rust core."
    dependsOn(":nativeBuildHost", generateTestKeystore)
    classpath = sourceSets["test"].runtimeClasspath
    mainClass.set("com.freedom.network.TestsKt")
    jvmArgs(
        "-Djava.library.path=$hostLibDir",
        "-Xcheck:jni",
        "-Dfreedom.test.keystore=${testKeystore.get().asFile.absolutePath}",
        "-Dfreedom.test.keystore.password=$testKeystorePassword",
    )
}

tasks.test {
    enabled = false // no JUnit by policy; `coreTest` is the JVM test suite
    dependsOn(coreTest)
}

tasks.check { dependsOn(coreTest) }

// ---- Release packaging (Windows host only): MSVC DLL + jpackage app-image with a bundled runtime.
val nativeBuildWindows = tasks.register<Exec>("nativeBuildWindows") {
    group = "build"
    description = "Builds freedom.dll for x86_64-pc-windows-msvc (Windows host)."
    enabled = isWindowsHost
    mustRunAfter(":nativeFormatCheck", ":nativeLint", ":nativeTest", ":nativeBuildHost")
    workingDir(nativeDir)
    // Static CRT (no VC++ redistributable) and LOAD_LIBRARY_SEARCH_SYSTEM32 (0x800) for the DLL's
    // own imports, so dependent system DLLs cannot be planted next to the application.
    environment("CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS", "-C target-feature=+crt-static -C link-arg=/DEPENDENTLOADFLAG:0x800")
    commandLine("cargo", "build", "--release", "--locked", "--target", "x86_64-pc-windows-msvc")
}

val wintunOutputFile = layout.buildDirectory.file("wintun/wintun.dll")
val ensureWintunDll = tasks.register("ensureWintunDll") {
    group = "distribution"
    description = "Ensures official Wintun 0.14.1 x64 wintun.dll is available (local cache or SHA-256 verified download)."
    val outFile = wintunOutputFile.get().asFile
    val localCandidates = listOf(
        layout.projectDirectory.file("Native/wintun.dll").asFile,
        nativeDir.file("wintun.dll").asFile,
        layout.projectDirectory.file("Source/Main/Resources/wintun.dll").asFile,
    )
    outputs.file(outFile)
    doLast {
        outFile.parentFile.mkdirs()
        val existing = localCandidates.firstOrNull { it.isFile && it.length() > 0L }
        if (existing != null) {
            if (existing.canonicalFile != outFile.canonicalFile) existing.copyTo(outFile, overwrite = true)
            return@doLast
        }
        if (outFile.isFile && outFile.length() > 0L) return@doLast

        val expectedZipSha256 = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
        val zipFile = File(outFile.parentFile, "wintun-0.14.1.zip")
        val url = URI("https://www.wintun.net/builds/wintun-0.14.1.zip").toURL()
        val conn = (url.openConnection() as HttpURLConnection).apply {
            connectTimeout = 15_000
            readTimeout = 30_000
            setRequestProperty("User-Agent", "FreedomNetwork-Build/1.0.0")
        }
        conn.inputStream.use { inp -> zipFile.outputStream().use { inp.copyTo(it) } }
        val digest = MessageDigest.getInstance("SHA-256").digest(zipFile.readBytes())
            .joinToString("") { "%02x".format(it) }
        check(digest == expectedZipSha256) {
            zipFile.delete()
            "wintun-0.14.1.zip SHA-256 mismatch: expected $expectedZipSha256, got $digest"
        }
        var extracted = false
        ZipInputStream(zipFile.inputStream().buffered()).use { zis ->
            while (true) {
                val entry = zis.nextEntry ?: break
                if (entry.name.equals("wintun/bin/amd64/wintun.dll", ignoreCase = true)) {
                    outFile.outputStream().use { zis.copyTo(it) }
                    extracted = true
                    break
                }
            }
        }
        zipFile.delete()
        check(extracted && outFile.isFile && outFile.length() > 0L) {
            "wintun/bin/amd64/wintun.dll missing from wintun-0.14.1.zip"
        }
    }
}

val packageInput = tasks.register<Copy>("packageInput") {
    dependsOn(tasks.jar, nativeBuildWindows, ensureWintunDll)
    from(tasks.jar)
    from(configurations.runtimeClasspath)
    from(nativeDir.file("target/x86_64-pc-windows-msvc/release/freedom.dll"))
    from(wintunOutputFile)
    into(layout.buildDirectory.dir("package/input"))
}

val packageWindows = tasks.register<Exec>("packageWindows") {
    group = "distribution"
    description = "Creates the Windows app-image with jpackage (JDK tool). Sign with signtool afterwards."
    enabled = isWindowsHost
    dependsOn(packageInput)
    val appVer = project.version.toString()
    val jdk = javaToolchains.launcherFor { languageVersion.set(JavaLanguageVersion.of(21)) }.get().metadata.installationPath
    val jpackageBin = jdk.file("bin/jpackage" + if (isWindowsHost) ".exe" else "").asFile.absolutePath
    val inputDir = layout.buildDirectory.dir("package/input").get().asFile.absolutePath
    val iconFile = layout.projectDirectory.file("Source/Main/Resources/icon.ico").asFile.absolutePath
    val outPath = layout.buildDirectory.dir("package/image").get().asFile.absolutePath
    doFirst { File(outPath).deleteRecursively() }
    commandLine(
        jpackageBin,
        "--type", "app-image", "--name", "FreedomNetwork", "--app-version", appVer,
        "--vendor", "Freedom Network", "--description", "Universal censorship bypass, privacy and high-speed network engine",
        "--input", inputDir,
        "--main-jar", "FreedomNetwork-$appVer.jar", "--main-class", "com.freedom.network.CoreKt",
        "--java-options", "-Djava.library.path=\$APPDIR",
        "--add-modules", "java.base,java.desktop,java.logging,java.net.http,jdk.crypto.ec,jdk.crypto.mscapi,jdk.charsets",
        "--jlink-options", "--strip-native-commands --strip-debug --no-man-pages --no-header-files --compress=zip-9",
        "--icon", iconFile,
        "--dest", outPath,
    )
}

