// SPDX-License-Identifier: GPL-3.0-or-later
plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

val vectorsDir = File(rootDir.parentFile, "protocol/vectors")

/**
 * The Firebase values the gms build needs, read from
 * src/gms/google-services.json without Google's Gradle plugin (the resource
 * names are the ones FirebaseInitProvider reads). Not secret. Empty if the
 * file is missing: the app then runs without Firebase.
 */
fun gmsValues(): Map<String, String> {
    val f = file("src/gms/google-services.json")
    if (!f.exists()) {
        logger.warn("nutus: src/gms/google-services.json missing; the gms build will have no Firebase")
        return emptyMap()
    }
    @Suppress("UNCHECKED_CAST")
    val json = groovy.json.JsonSlurper().parse(f) as Map<String, Any?>
    val project = json["project_info"] as Map<String, Any?>
    @Suppress("UNCHECKED_CAST")
    val client = (json["client"] as List<Map<String, Any?>>).first {
        val info = (it["client_info"] as Map<String, Any?>)["android_client_info"] as Map<String, Any?>
        info["package_name"] == "dev.nutus.app"
    }
    @Suppress("UNCHECKED_CAST")
    val apiKey = (client["api_key"] as List<Map<String, Any?>>).first()["current_key"] as String
    return mapOf(
        "google_app_id" to ((client["client_info"] as Map<String, Any?>)["mobilesdk_app_id"] as String),
        "gcm_defaultSenderId" to (project["project_number"] as String),
        "project_id" to (project["project_id"] as String),
        "google_api_key" to apiKey,
    ) + listOfNotNull((project["storage_bucket"] as String?)?.let { "google_storage_bucket" to it })
}

android {
    // The application id is permanent: installed apps, F-Droid and the
    // Firebase project (gms) all know the app by it.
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
        versionCode = 6
        versionName = "0.3.2"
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
    // foss: F-Droid, no Google code, woken through UnifiedPush. gms: the same
    // app plus Firebase Cloud Messaging for the wake (GitHub releases). Same
    // application id and signing key: switching keeps keys and pairings.
    flavorDimensions += "push"
    productFlavors {
        create("foss") { dimension = "push" }
        create("gms") {
            dimension = "push"
            buildConfigField("String", "WAKE_RELAY", "\"https://nutus-relay.raffysommy.workers.dev\"")
            gmsValues().forEach { (k, v) -> resValue("string", k, v) }
        }
    }
    buildFeatures {
        resValues = true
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
    // Firebase Cloud Messaging, gms build only (GPL exception: see COPYING.gms).
    "gmsImplementation"(libs.firebase.messaging)
    // Play services brings Fragment 1.1, which breaks registerForActivityResult.
    "gmsImplementation"(libs.androidx.fragment)
}
