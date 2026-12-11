// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
    id("org.mozilla.rust-android-gradle.rust-android")
}

android {
    namespace = "app.razvilka"
    compileSdk = 35

    defaultConfig {
        applicationId = "app.razvilka"
        // 26: SSHJ (установка сервера на VPS) требует Android 8+.
        minSdk = 26
        targetSdk = 35
        versionCode = 5
        versionName = "1.4.0"
    }

    // NDK, которым собирается Rust-крейт. Укажите установленную у вас версию
    // (Android Studio → SDK Manager → NDK (Side by side)).
    ndkVersion = "27.1.12297006"

    // Постоянная debug-подпись: обновления ставятся поверх без удаления.
    signingConfigs {
        getByName("debug") {
            storeFile = rootProject.file("razvilka-debug.p12")
            storeType = "pkcs12"
            storePassword = "android"
            keyAlias = "androiddebugkey"
            keyPassword = "android"
        }
    }
    // Отдельный APK под каждый процессор + универсальный (все ABI).
    splits {
        abi {
            isEnable = true
            reset()
            include("arm64-v8a", "armeabi-v7a", "x86_64", "x86")
            isUniversalApk = true
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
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
    }
    packaging {
        resources.excludes += "/META-INF/{AL2.0,LGPL2.1}"
        resources.excludes += "/META-INF/INDEX.LIST"
        resources.excludes += "/META-INF/DEPENDENCIES"
        resources.excludes += "/META-INF/LICENSE.md"
        resources.excludes += "/META-INF/NOTICE.md"
        resources.excludes += "/META-INF/versions/9/OSGI-INF/MANIFEST.MF"
    }
}

// ─── Rust: сборка librazvilka_android.so для всех ABI и укладка в jniLibs ───
// Требует: установленный NDK (ndkVersion выше) и rust-таргеты Android:
//   rustup target add aarch64-linux-android armv7-linux-androideabi \
//                     x86_64-linux-android i686-linux-android
cargo {
    // Путь к Rust-крейту JNI-моста относительно каталога этого модуля (app/).
    module = "../../android-jni"
    libname = "razvilka_android"
    // ABI сборки: универсальный APK под все процессоры Android —
    //   arm64 (современные телефоны), arm (старые 32-битные), x86_64 и x86
    //   (эмуляторы, Chromebook, планшеты на Intel).
    // CI передаёт -PrustTargets=arm64 (наследие), поэтому список задаётся
    // свойством rustAbis; сузить для быстрой локальной сборки:
    //   ./gradlew assembleDebug -PrustAbis=arm64
    targets = (project.findProperty("rustAbis") as String?)?.split(",")
        ?: listOf("arm64", "arm", "x86_64", "x86")
    profile = "release"
    // minSdk для нативной части — совпадает с android.defaultConfig.minSdk.
    apiLevel = 24
}

// Rust собирается до упаковки нативных библиотек.
tasks.matching { it.name.matches(Regex("merge.*JniLibFolders")) }.configureEach {
    dependsOn("cargoBuild")
}
// Сервер CSQTT 2.1.9 для вкладки «VPS» (deploy.sh + csqtt-linux-*) — в git не
// хранится, скачивается из официального релиза с проверкой sha256.
val fetchServerAssets by tasks.registering(Exec::class) {
    val script = rootProject.file("../tools/fetch_server_assets.sh")
    onlyIf { !file("src/main/assets/csqtt-linux-arm64").exists() }
    commandLine("bash", script.absolutePath)
}

tasks.named("preBuild").configure {
    dependsOn("cargoBuild", fetchServerAssets)
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.6")
    implementation("androidx.activity:activity-compose:1.9.3")

    val composeBom = platform("androidx.compose:compose-bom:2024.10.00")
    implementation(composeBom)
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.6")
    implementation("androidx.lifecycle:lifecycle-viewmodel-ktx:2.8.6")

    // Установка сервера на VPS по SSH (как в CSQTT v2.1.9)
    implementation("com.hierynomus:sshj:0.38.0") {
        exclude(group = "org.bouncycastle", module = "bcprov-jdk18on")
        exclude(group = "org.bouncycastle", module = "bcpkix-jdk18on")
        exclude(group = "org.bouncycastle", module = "bcutil-jdk18on")
    }
    implementation("org.bouncycastle:bcprov-jdk18on:1.85")
    implementation("org.bouncycastle:bcpkix-jdk18on:1.85")
    implementation("org.bouncycastle:bcutil-jdk18on:1.85")
}
