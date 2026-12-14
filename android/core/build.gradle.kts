// SPDX-License-Identifier: GPL-3.0-or-later
//
// Android library wrapping nutus-core through UniFFI. The Rust library is
// built by cargo-ndk (arm64-v8a) for the device and by cargo for the host,
// whose build also feeds uniffi-bindgen and the JVM unit tests. Debug builds
// enable the `test-vectors` feature; release builds do not.

import com.android.build.api.variant.Variant
import javax.inject.Inject
import org.gradle.process.ExecOperations

plugins {
    alias(libs.plugins.android.library)
}

val repoRoot: File = rootDir.parentFile
val cargoTargetDir = File(repoRoot, "target")
val vectorsDir = File(repoRoot, "protocol/vectors")

android {
    namespace = "dev.nutus.core"
    compileSdk {
        version = release(libs.versions.compile.sdk.api.get().toInt()) {
            minorApiLevel = libs.versions.compile.sdk.minor.get().toInt()
        }
    }
    buildToolsVersion = libs.versions.build.tools.get()
    ndkVersion = libs.versions.ndk.get()
    defaultConfig {
        minSdk = libs.versions.min.sdk.get().toInt()
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    sourceSets {
        getByName("androidTest").assets.directories.add(vectorsDir.path)
    }
    testOptions {
        unitTests.all {
            it.systemProperty("jna.library.path", File(cargoTargetDir, "debug").path)
            it.systemProperty("nutus.vectors.dir", vectorsDir.path)
            it.dependsOn("cargoHostDebug")
        }
    }
}

/** Runs cargo with the given arguments in the repository root. */
abstract class CargoTask @Inject constructor(private val exec: ExecOperations) : DefaultTask() {
    @get:Input abstract val cargoArgs: ListProperty<String>
    @get:Internal abstract val workDir: DirectoryProperty

    @TaskAction
    fun run() {
        exec.exec {
            workingDir(workDir.get().asFile)
            commandLine(listOf("cargo") + cargoArgs.get())
        }
    }
}

/** Builds nutus-ffi for arm64-v8a with cargo-ndk into [outputDir]. */
abstract class CargoNdkTask @Inject constructor(private val exec: ExecOperations) : DefaultTask() {
    @get:Input abstract val minSdk: Property<String>
    @get:Input abstract val extraArgs: ListProperty<String>
    @get:Internal abstract val workDir: DirectoryProperty
    @get:OutputDirectory abstract val outputDir: DirectoryProperty

    // Gradle does not see the Rust sources; cargo decides what is stale.
    init {
        outputs.upToDateWhen { false }
    }

    @TaskAction
    fun run() {
        exec.exec {
            workingDir(workDir.get().asFile)
            commandLine(
                listOf(
                    "cargo", "ndk", "-t", "arm64-v8a", "--platform", minSdk.get(),
                    "-o", outputDir.get().asFile.path, "build", "-p", "nutus-ffi",
                ) + extraArgs.get(),
            )
        }
    }
}

/** Generates Kotlin bindings from a built host library (library mode). */
abstract class BindgenTask @Inject constructor(private val exec: ExecOperations) : DefaultTask() {
    @get:InputFile abstract val library: RegularFileProperty
    @get:Internal abstract val workDir: DirectoryProperty
    @get:OutputDirectory abstract val outputDir: DirectoryProperty

    @TaskAction
    fun run() {
        val out = outputDir.get().asFile
        out.deleteRecursively()
        exec.exec {
            workingDir(workDir.get().asFile)
            commandLine(
                "cargo", "run", "--quiet", "-p", "nutus-ffi", "--features", "uniffi/cli",
                "--bin", "uniffi-bindgen", "--", "generate", "--no-format",
                "--library", library.get().asFile.path, "--language", "kotlin",
                "--out-dir", out.path,
            )
        }
    }
}

fun features(debug: Boolean) = if (debug) listOf("--features", "test-vectors") else emptyList()

// Host builds: the JVM tests load target/<profile>/libnutus_ffi.so, and the
// bindings are generated from it so they match the device library exactly.
listOf("debug", "release").forEach { profile ->
    val debug = profile == "debug"
    val cap = profile.replaceFirstChar { it.uppercase() }
    tasks.register<CargoTask>("cargoHost$cap") {
        workDir.set(repoRoot)
        cargoArgs.set(
            listOf("build", "-p", "nutus-ffi") + features(debug) +
                (if (debug) emptyList() else listOf("--release")),
        )
    }
}

androidComponents {
    onVariants { variant: Variant ->
        val debug = variant.buildType == "debug"
        val profile = if (debug) "debug" else "release"
        val cap = variant.name.replaceFirstChar { it.uppercase() }

        val ndk = tasks.register<CargoNdkTask>("cargoNdk$cap") {
            workDir.set(repoRoot)
            minSdk.set(libs.versions.min.sdk.get())
            extraArgs.set(features(debug) + (if (debug) emptyList() else listOf("--release")))
        }
        variant.sources.jniLibs?.addGeneratedSourceDirectory(ndk, CargoNdkTask::outputDir)

        val bindgen = tasks.register<BindgenTask>("uniffiBindgen$cap") {
            dependsOn("cargoHost${profile.replaceFirstChar { it.uppercase() }}")
            workDir.set(repoRoot)
            library.set(File(cargoTargetDir, "$profile/libnutus_ffi.so"))
            outputDir.set(layout.buildDirectory.dir("generated/uniffi/${variant.name}"))
        }
        variant.sources.kotlin?.addGeneratedSourceDirectory(bindgen, BindgenTask::outputDir)
    }
}

dependencies {
    implementation("${libs.jna.get()}@aar")
    debugImplementation(libs.kotlinx.serialization.json)

    testImplementation(libs.junit)
    testImplementation(libs.jna)

    androidTestImplementation(libs.junit)
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.androidx.test.ext.junit)
}
