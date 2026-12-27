plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "io.github.lm705.vair"
    compileSdk { version = release(37) { minorApiLevel = 1 } } // Compose asks for it
    buildToolsVersion = "36.0.0"

    defaultConfig {
        applicationId = "io.github.lm705.vair"
        minSdk = 26
        targetSdk = 36
        versionCode = 11
        versionName = "0.11"
    }
    buildTypes {
        // Beside the release on one phone, with lists of its own.
        debug {
            applicationIdSuffix = ".debug"
            ndk { abiFilters += listOf("arm64-v8a", "x86_64") }
        }
        release {
            // Every phone of today. Compose has code for other processors too, and with it
            // the app could be installed where there are no engines for it.
            ndk { abiFilters += "arm64-v8a" }
            // Takes out what is not used of the libraries.
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }
    buildFeatures { compose = true }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    // The engines, made by ../build.sh.
    implementation(files("libs/libvair.aar"))

    implementation(platform("androidx.compose:compose-bom:2026.12.00"))
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.activity:activity-compose:1.13.1")

    // Reads QR codes, on the phone itself.
    implementation("com.google.zxing:core:3.6.0")
}
