import java.security.MessageDigest
import java.util.Properties

plugins {
    java
    id("com.gradleup.shadow")
}

group = "com.cl3t4p"
version = rootProject.version

dependencies {
    implementation(project(":client:boot-api"))
    implementation("org.bouncycastle:bcprov-jdk18on:1.87")
}

// Installer defaults & trust roots: -Ppack folder, else rootProject.projectDir
val packFolder = providers.gradleProperty("pack").orNull
val packDir = if (packFolder != null) {
    gradle.startParameter.currentDir.resolve(packFolder).normalize()
} else {
    rootProject.projectDir
}
val packConfig = packDir.resolve("installer.properties")
val defaultKeys = packDir.resolve("packsync-keys.json")
val defaultRoot = packDir.resolve("packsync-root.json")

val installer = Properties()
if (packConfig.isFile) packConfig.reader().use { installer.load(it) }

val icon = installer.getProperty("icon")?.trim()?.takeIf { it.isNotEmpty() }?.let { packDir.resolve(it) }
if (icon != null && !icon.isFile) throw GradleException("$packConfig: icon file '$icon' not found")

val rootProp = providers.gradleProperty("root").orNull?.trim()?.takeIf { it.isNotEmpty() }
    ?: installer.getProperty("root")?.trim()?.takeIf { it.isNotEmpty() }
val rootFile = when {
    rootProp != null -> packDir.resolve(rootProp).also {
        if (!it.isFile) throw GradleException("Pinned root file '$it' not found")
    }
    defaultRoot.isFile -> defaultRoot
    else -> null
}

val allowNoKeys = providers.gradleProperty("allowNoKeys").orNull
    ?.let { it.equals("true", ignoreCase = true) || it == "1" } ?: false
val allowLegacyKeys = providers.gradleProperty("allowLegacyKeys").orNull
    ?.let { it.equals("true", ignoreCase = true) || it == "1" } ?: false

val keysProp = installer.getProperty("keys")?.trim()?.takeIf { it.isNotEmpty() }
// Legacy static packsync-keys.json is deprecated and NEVER embedded when packsync-root.json is present
// (prevents 404 downgrade attacks back to revoked legacy keys).
val keysFile = if (rootFile != null) {
    null
} else if (allowLegacyKeys) {
    when {
        keysProp != null -> packDir.resolve(keysProp).also {
            if (!it.isFile) throw GradleException("$packConfig: keys file '$it' not found")
        }
        defaultKeys.isFile -> defaultKeys
        else -> null
    }
} else {
    null
}

if (rootFile == null) {
    if (allowLegacyKeys && keysFile != null) {
        logger.warn("WARNING: building DEPRECATED legacy packsync.jar with packsync-keys.json only (no packsync-root.json; self-updates disabled)")
    } else if (allowNoKeys) {
        logger.warn("WARNING: building packsync.jar WITHOUT embedded packsync-root.json (-PallowNoKeys=true; dev/test use only)")
    } else {
        throw GradleException(
            "packsync-root.json not found in $packDir (and -Proot=<file> not specified). " +
                "Self-update Root trust is mandatory for packsync.jar: initialize Root v1 with 'packsync-srv root init', " +
                "pass '--root <packsync-root.json>' (or place packsync-root.json in $packDir), or pass '--allow-no-keys' for dev/test builds."
        )
    }
}

evaluationDependsOn(":client:core")
val coreShadowTask = project(":client:core").tasks.named("shadowJar")
val baselineGenDir = layout.buildDirectory.dir("generated-baseline")

val prepareBaselineCore by tasks.registering {
    dependsOn(coreShadowTask)
    inputs.files(coreShadowTask.map { it.outputs.files })
    outputs.dir(baselineGenDir)
    doLast {
        val coreJar = coreShadowTask.get().outputs.files.singleFile
        val outDir = baselineGenDir.get().asFile
        outDir.mkdirs()
        val destJar = outDir.resolve("baseline-core.jar")
        coreJar.copyTo(destJar, overwrite = true)
        val md = MessageDigest.getInstance("SHA-256")
        val digest = md.digest(destJar.readBytes()).joinToString("") { "%02x".format(it) }
        outDir.resolve("baseline-core.sha256").writeText(digest + "\n")
    }
}

tasks.compileJava {
    options.release = 17
    options.encoding = "UTF-8"
}

tasks.processResources {
    dependsOn(prepareBaselineCore)
    from(baselineGenDir)
    if (packConfig.isFile) from(packConfig) { rename { "packsync-installer.properties" } }
    if (icon != null) from(icon) { rename { "packsync-icon.png" } }
    if (rootFile != null) from(rootFile) { rename { "packsync-root.json" } }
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
    relocate("org.bouncycastle", "com.cl3t4p.packsync.boot.shaded.org.bouncycastle")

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
            "Main-Class" to "com.cl3t4p.packsync.boot.Main",
            "Premain-Class" to "com.cl3t4p.packsync.boot.Agent",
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
