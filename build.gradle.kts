import java.util.Properties

// ./gradlew build                      -> build/libs/packsync.jar (requires packsync-keys.json or -PallowNoKeys=true)
// ./gradlew build -Ppack=../MyPack     -> build/libs/<pack>-installer.jar, with MyPack/installer.properties, icon, and packsync-keys.json baked in
// Needs a JDK 17+. Output is a single self-contained jar with shaded, minimized Bouncy Castle ML-DSA-87 verifier that runs on Java 17+.
plugins {
    java
    id("com.gradleup.shadow") version "9.6.1"
}

group = "com.cl3t4p"
version = "2.0.0"

repositories {
    mavenCentral()
}

dependencies {
    // Official Bouncy Castle provider (used via lightweight API, relocated & minimized into packsync.jar)
    implementation("org.bouncycastle:bcprov-jdk18on:1.87")
}

// Installer defaults & keys: the -Ppack folder, else this project folder
val packFolder = providers.gradleProperty("pack").orNull
val packDir = if (packFolder != null) gradle.startParameter.currentDir.resolve(packFolder).normalize() else projectDir
val packConfig = packDir.resolve("installer.properties")
val defaultKeys = packDir.resolve("packsync-keys.json")
if (packFolder != null && !packConfig.isFile && !defaultKeys.isFile) {
    throw GradleException("Neither $packConfig nor $defaultKeys found")
}

val installer = Properties()
if (packConfig.isFile) packConfig.reader().use { installer.load(it) }

val icon = installer.getProperty("icon")?.trim()?.takeIf { it.isNotEmpty() }?.let { packDir.resolve(it) }
if (icon != null && !icon.isFile) throw GradleException("$packConfig: icon file '$icon' not found")

val keysProp = installer.getProperty("keys")?.trim()?.takeIf { it.isNotEmpty() }
val keysFile = when {
    keysProp != null -> packDir.resolve(keysProp).also {
        if (!it.isFile) throw GradleException("$packConfig: keys file '$it' not found")
    }
    defaultKeys.isFile -> defaultKeys
    else -> null
}

val allowNoKeys = providers.gradleProperty("allowNoKeys").orNull
    ?.let { it.equals("true", ignoreCase = true) || it == "1" } ?: false

if (keysFile == null) {
    if (allowNoKeys) {
        logger.warn("WARNING: building packsync.jar WITHOUT embedded packsync-keys.json (-PallowNoKeys=true); runtime requires -Dpacksync.keys=<path>")
    } else {
        throw GradleException(
            "No packsync-keys.json found in $packDir (and no keys= in installer.properties). " +
                "Generate keys with 'packsync-srv keygen', place packsync-keys.json in $packDir, or pass -PallowNoKeys=true."
        )
    }
}

tasks.compileJava {
    options.release = 17
    options.encoding = "UTF-8"
}

tasks.processResources {
    if (packConfig.isFile) from(packConfig) { rename { "packsync-installer.properties" } }
    if (icon != null) from(icon) { rename { "packsync-icon.png" } }
    if (keysFile != null) from(keysFile) { rename { "packsync-keys.json" } }
}

tasks.jar {
    enabled = false
}

tasks.shadowJar {
    val pack = installer.getProperty("pack")?.trim()?.replace(Regex("[^A-Za-z0-9._-]"), "-")
    val jarNameOverride = providers.gradleProperty("jarName").orNull?.trim()?.takeIf { it.isNotEmpty() }
    archiveClassifier.set("")
    archiveFileName.set(
        jarNameOverride ?: if (packFolder != null) "${pack ?: packDir.name}-installer.jar" else "packsync.jar"
    )
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true

    minimize()
    relocate("org.bouncycastle", "com.cl3t4p.packsync.shaded.org.bouncycastle")

    exclude(
        "META-INF/*.SF",
        "META-INF/*.DSA",
        "META-INF/*.RSA",
        "META-INF/versions/**",
        "module-info.class",
        "org/bouncycastle/jcajce/**",
        "org/bouncycastle/jce/**",
        "org/bouncycastle/pqc/**",
        "org/bouncycastle/x509/**",
        "org/bouncycastle/ldap/**",
        "org/bouncycastle/i18n/**",
        "org/bouncycastle/crypto/agreement/**",
        "org/bouncycastle/crypto/ec/**",
        "org/bouncycastle/crypto/encodings/**",
        "org/bouncycastle/crypto/engines/**",
        "org/bouncycastle/crypto/fpe/**",
        "org/bouncycastle/crypto/generators/**",
        "org/bouncycastle/crypto/hpke/**",
        "org/bouncycastle/crypto/kems/**",
        "org/bouncycastle/crypto/macs/**",
        "org/bouncycastle/crypto/modes/**",
        "org/bouncycastle/crypto/paddings/**",
        "org/bouncycastle/crypto/parsers/**",
        "org/bouncycastle/crypto/prng/**",
        "org/bouncycastle/crypto/threshold/**",
        "org/bouncycastle/crypto/tls/**",
        "org/bouncycastle/crypto/util/**",
        "org/bouncycastle/util/io/pem/**",
        "org/bouncycastle/util/test/**"
    )

    manifest {
        attributes(
            "Main-Class" to "com.cl3t4p.packsync.Main",
            "Premain-Class" to "com.cl3t4p.packsync.Agent",
            "Implementation-Title" to "packsync",
            "Implementation-Version" to project.version,
        )
    }

    val jarFile = archiveFile
    doLast { println("Built ${jarFile.get().asFile}") }
}

tasks.assemble {
    dependsOn(tasks.shadowJar)
}
