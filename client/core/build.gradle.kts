plugins {
    java
    id("com.gradleup.shadow")
}

group = "com.cl3t4p"
version = rootProject.version

dependencies {
    compileOnly(project(":client:boot-api"))
    testImplementation(project(":client:boot-api"))
    implementation("org.bouncycastle:bcprov-jdk18on:1.87")
}

tasks.compileJava {
    options.release = 17
    options.encoding = "UTF-8"
}

tasks.jar {
    enabled = false
}

tasks.shadowJar {
    archiveClassifier.set("")
    archiveFileName.set("packsync-core.jar")
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true

    minimize()
    relocate("org.bouncycastle", "com.cl3t4p.packsync.core.shaded.org.bouncycastle")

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
            "Core-Entry-Class" to "com.cl3t4p.packsync.CoreMain",
            "Implementation-Title" to "packsync-core",
            "Implementation-Version" to project.version,
        )
    }

    val jarFile = archiveFile
    doLast { println("Built ${jarFile.get().asFile}") }
}

tasks.assemble {
    dependsOn(tasks.shadowJar)
}
