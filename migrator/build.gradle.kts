import java.security.MessageDigest
import java.util.zip.ZipFile

plugins {
    java
}

group = "com.cl3t4p"
version = "1.0.0"

val stubSourceSet = sourceSets.create("stub")

dependencies {
    compileOnly(stubSourceSet.output)
}

tasks.named<JavaCompile>("compileStubJava") {
    options.release = 17
    options.encoding = "UTF-8"
}

tasks.compileJava {
    dependsOn("compileStubJava")
    options.release = 17
    options.encoding = "UTF-8"
}

evaluationDependsOn(":client:boot")
val bootShadowTask = project(":client:boot").tasks.named("shadowJar")
val nextShaProp = providers.gradleProperty("nextJarSha256").orNull?.trim()?.lowercase()
val nextJarProp = providers.gradleProperty("nextJar").orNull?.trim()
val shaGenDir = layout.buildDirectory.dir("generated-migrator-sha")

val allowNoKeysProp = providers.gradleProperty("allowNoKeys").orNull ?: ""
val allowLegacyKeysProp = providers.gradleProperty("allowLegacyKeys").orNull ?: ""

val prepareNextJarSha by tasks.registering {
    inputs.property("nextJarSha256", nextShaProp ?: "")
    inputs.property("nextJar", nextJarProp ?: "")
    inputs.property("allowNoKeys", allowNoKeysProp)
    inputs.property("allowLegacyKeys", allowLegacyKeysProp)
    if (nextJarProp != null) {
        inputs.file(rootProject.file(nextJarProp))
    } else if (nextShaProp == null) {
        dependsOn(bootShadowTask)
        inputs.files(bootShadowTask.map { it.outputs.files })
    }
    outputs.dir(shaGenDir)
    doLast {
        val outDir = shaGenDir.get().asFile
        outDir.mkdirs()
        val sha = when {
            nextShaProp != null -> {
                if (!nextShaProp.matches(Regex("[0-9a-f]{64}"))) {
                    throw GradleException("-PnextJarSha256 must be 64 lowercase hex chars")
                }
                nextShaProp
            }
            nextJarProp != null -> {
                val f = rootProject.file(nextJarProp)
                if (!f.isFile) throw GradleException("-PnextJar file not found: $f")
                val allowNoRoot = providers.gradleProperty("allowNoKeys").orNull?.equals("true", ignoreCase = true) == true
                    || providers.gradleProperty("allowLegacyKeys").orNull?.equals("true", ignoreCase = true) == true
                if (!allowNoRoot) {
                    val hasRoot = ZipFile(f).use { it.getEntry("packsync-root.json") != null }
                    if (!hasRoot) {
                        throw GradleException(
                            "Refusing to build packsync-migrator.jar: -PnextJar ${f.name} does not contain /packsync-root.json " +
                                "(pass -PallowNoKeys=true for dev builds)"
                        )
                    }
                }
                MessageDigest.getInstance("SHA-256").digest(f.readBytes()).joinToString("") { "%02x".format(it) }
            }
            else -> {
                val f = bootShadowTask.get().outputs.files.singleFile
                val allowNoRoot = providers.gradleProperty("allowNoKeys").orNull?.equals("true", ignoreCase = true) == true
                    || providers.gradleProperty("allowLegacyKeys").orNull?.equals("true", ignoreCase = true) == true
                if (!allowNoRoot) {
                    val hasRoot = ZipFile(f).use { it.getEntry("packsync-root.json") != null }
                    if (!hasRoot) {
                        throw GradleException(
                            "Refusing to build packsync-migrator.jar: target ${f.name} does not contain /packsync-root.json " +
                                "(build with --root <packsync-root.json>, or pass -PallowNoKeys=true for dev builds)"
                        )
                    }
                }
                MessageDigest.getInstance("SHA-256").digest(f.readBytes()).joinToString("") { "%02x".format(it) }
            }
        }
        outDir.resolve("packsync-next.sha256").writeText(sha + "\n")
    }
}

tasks.processResources {
    dependsOn(prepareNextJarSha)
    from(shaGenDir)
}

tasks.jar {
    archiveBaseName.set("packsync-migrator")
    archiveVersion.set("")
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
    manifest {
        attributes(
            "Implementation-Title" to "packsync-migrator",
            "Implementation-Version" to project.version,
        )
    }
    val jarFile = archiveFile
    doLast { println("Built ${jarFile.get().asFile}") }
}
