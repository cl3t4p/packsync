import java.util.Properties

// ./gradlew build                      -> build/libs/packsync.jar
// ./gradlew build -Ppack=../MyPack     -> build/libs/<pack>-installer.jar, with MyPack/installer.properties and its icon baked in
// Needs a JDK 17+. The jar runs on Java 17+, i.e. Minecraft 1.18+.
plugins {
    java
}

group = "com.cl3t4p"
version = "1.0.0"

// Installer defaults: the -Ppack folder, else an installer.properties in this folder (copy installer.properties.example)
val packFolder = providers.gradleProperty("pack").orNull
val packDir = if (packFolder != null) gradle.startParameter.currentDir.resolve(packFolder).normalize() else projectDir
val packConfig = packDir.resolve("installer.properties")
if (packFolder != null && !packConfig.isFile) throw GradleException("$packConfig not found")

val installer = Properties()
if (packConfig.isFile) packConfig.reader().use { installer.load(it) }
val icon = installer.getProperty("icon")?.trim()?.takeIf { it.isNotEmpty() }?.let { packDir.resolve(it) }
if (icon != null && !icon.isFile) throw GradleException("$packConfig: icon file '$icon' not found")

tasks.compileJava {
    options.release = 17
    options.encoding = "UTF-8"
}

tasks.processResources {
    if (packConfig.isFile) from(packConfig) { rename { "packsync-installer.properties" } }
    if (icon != null) from(icon) { rename { "packsync-icon.png" } }
}

tasks.jar {
    val pack = installer.getProperty("pack")?.trim()?.replace(Regex("[^A-Za-z0-9._-]"), "-")
    archiveFileName = if (packFolder != null) "${pack ?: packDir.name}-installer.jar" else "packsync.jar"
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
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
