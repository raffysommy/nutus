// SPDX-License-Identifier: GPL-3.0-or-later
plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

val vectorsDir = File(rootDir.parentFile, "protocol/vectors")

android {
    // Placeholder application id, to be confirmed before the first release.
    namespace = "dev.nutus.app"
    compileSdk {
        version = release(libs.versions.compile.sdk.api.get().toInt()) {
            minorApiLevel = libs.versions.compile.sdk.minor.get().toInt()
        }
    }
    buildToolsVersion = libs.versions.build.tools.get()
    ndkVersion = libs.versions.ndk.get()
    defaultConfig {
        applicationId = "dev.nutus.app"
        minSdk = libs.versions.min.sdk.get().toInt()
        targetSdk = libs.versions.target.sdk.get().toInt()
        versionCode = 1
        versionName = "0.0.1"
        ndk { abiFilters += "arm64-v8a" }
    }
    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
    sourceSets {
        // The debug app runs the protocol vectors on the device.
        getByName("debug").assets.directories.add(vectorsDir.path)
    }
    dependenciesInfo {
        // F-Droid: no Google-signed dependency metadata blob.
        includeInApk = false
        includeInBundle = false
    }
}

dependencies {
    implementation(project(":core"))
    implementation(platform(libs.compose.bom))
    implementation(libs.compose.ui)
    implementation(libs.compose.material3)
    implementation(libs.activity.compose)
    // QR scanning without Google Play Services; core pinned to the current release.
    implementation(libs.zxing.embedded)
    implementation(libs.zxing.core)
    // UnifiedPush (Apache-2.0), no Google Play Services: wakes the app for ntfy requests.
    implementation(libs.unifiedpush.connector)
}
