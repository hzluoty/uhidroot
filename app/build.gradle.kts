@file:Suppress("UnstableApiUsage")

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

// Keep this module's output under the repository-root build/ directory.
layout.buildDirectory.set(rootProject.layout.buildDirectory.dir("app"))

val appName = "uhidroot"
val appVersionName = "1.5.0"

/* 版本号固定在仓库里：用 git 提交数会随克隆方式变化（完整克隆与浅克隆实测 10 / 1），
 * 浅克隆构建的发布包可能因版本号倒退而无法覆盖升级。发版仍可用 -PverCode 显式覆盖。 */
val baseVersionCode = 93
val versionCodeOverride = (project.findProperty("verCode") as String?)?.toIntOrNull()
val effectiveVersionCode = versionCodeOverride ?: baseVersionCode


android {
    namespace = "com.uhidroot.app"
    compileSdk {
        version = release(37) {
            minorApiLevel = 2
        }
    }
    defaultConfig {
        applicationId = "com.uhidroot.app"
        minSdk = 31
        targetSdk = 37
        versionCode = effectiveVersionCode
        versionName = appVersionName
    }
    androidResources {
        localeFilters += listOf("en", "zh")
    }
    testOptions {
        unitTests.isIncludeAndroidResources = true
    }
    val properties = Properties()
    runCatching { properties.load(project.rootProject.file("local.properties").inputStream()) }
    val keystorePath = (properties.getProperty("KEYSTORE_PATH") ?: System.getenv("KEYSTORE_PATH"))?.trim()?.takeIf { it.isNotEmpty() }
    val keystorePwd = properties.getProperty("KEYSTORE_PASS") ?: System.getenv("KEYSTORE_PASS")
    val alias = properties.getProperty("KEY_ALIAS") ?: System.getenv("KEY_ALIAS")
    val pwd = properties.getProperty("KEY_PASSWORD") ?: System.getenv("KEY_PASSWORD")
    val keystoreFile = keystorePath?.let(::file)?.takeIf { it.isFile && it.length() > 0L }
    if (keystoreFile != null) {
        signingConfigs {
            create("release") {
                storeFile = keystoreFile
                storePassword = keystorePwd
                keyAlias = alias
                keyPassword = pwd
                /* 三种方案全开：v3-only 在部分第三方安装器/旧版本上会被判"安装包已损坏"。 */
                enableV1Signing = true
                enableV2Signing = true
                enableV3Signing = true
            }
        }
    }
    /* 发版纪律：release 包必须用正式证书签名。
     * 旧行为在无 keystore 时静默回落到 debug 证书（CN=Android Debug），
     * 分发出的包与 debug 同签名、无法覆盖升级，且现场无法区分。 */
    gradle.taskGraph.whenReady {
        val buildingRelease = allTasks.any { t ->
            t.project == project && t.name.matches(Regex("(assemble|bundle|package)Release.*"))
        }
        if (buildingRelease && keystoreFile == null) {
            throw GradleException(
                "release 构建需要正式签名密钥：请提供 KEYSTORE_PATH / KEYSTORE_PASS / KEY_ALIAS / KEY_PASSWORD" +
                    "（环境变量或 local.properties）。无密钥时不再回落到 debug 证书。"
            )
        }
    }
    buildTypes {
        release {
            optimization.enable = true
            vcsInfo.include = false
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            signingConfig = signingConfigs.getByName(if (keystoreFile != null) "release" else "debug")
        }
        debug {
            /* 调试包固定用调试证书。此前跟随 keystore，配了正式密钥后调试包与正式包同签名，
             * 版本号符合升级条件时可能覆盖正式安装。 */
            signingConfig = signingConfigs.getByName("debug")
        }
    }
    buildFeatures {
        buildConfig = true
    }
    dependenciesInfo {
        includeInApk = false
        includeInBundle = false
    }
    // The native exploit runtime is deliberately shipped only for arm64.
    lint {
        disable += "ChromeOsAbiSupport"
    }
    packaging {
        jniLibs {
            useLegacyPackaging = true
            excludes += "lib/*/libandroidx.graphics.path.so"
        }
        resources {
            /* zstd-jni 的 jar 里带桌面平台的 .dll/.dylib，它们是 JAR 资源而不是 jniLibs，
             * 必须在这一层排除；Android 只用到 lib/arm64-v8a 下的 .so。 */
            excludes += setOf("win/**", "darwin/**")
            /* commons-codec 的双重 Metaphone 语言数据表：本 App 不用，127 个文件 / 230 KB。 */
            excludes += setOf("org/apache/commons/codec/language/bm/**")
        }
        dex {
            useLegacyPackaging = true
        }
    }
    splits {
        abi {
            isEnable = true
            isUniversalApk = false
            reset()
            include("arm64-v8a")
        }
    }
}

base {
    /* 文件名里的版本号要与 versionCode 一致：-PverCode 覆盖时不能仍用 git 计数 */
    archivesName.set("$appName-v$appVersionName(" + effectiveVersionCode + ")")
}

kotlin {
    jvmToolchain(21)
}


dependencies {
    implementation("androidx.activity:activity-compose:1.13.0")
    implementation("androidx.compose.foundation:foundation:1.12.1")
    implementation("androidx.compose.material:material-icons-extended:1.7.8")
    implementation("org.apache.commons:commons-compress:1.28.0")
    /* OP_REPLACE_ZSTD (payload op type 14)：Commons Compress 的 zstd 流实现依赖它。 */
    implementation("com.github.luben:zstd-jni:1.5.7-6")
    implementation("dev.rikka.shizuku:api:13.1.5")
    implementation("dev.rikka.shizuku:provider:13.1.5")
    implementation("top.yukonga.miuix.kmp:miuix-ui:0.9.4")
    implementation("top.yukonga.miuix.kmp:miuix-nav:0.9.4")
    implementation("top.yukonga.miuix.kmp:miuix-icons:0.9.4")
    implementation("top.yukonga.miuix.kmp:miuix-preference:0.9.4")
    /* Shizuku 的 moe.shizuku.server 存根由 dev.rikka.shizuku:api 传递依赖提供。 */

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.robolectric:robolectric:4.17")
}
