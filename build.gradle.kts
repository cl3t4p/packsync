plugins {
    base
    id("com.gradleup.shadow") version "9.6.1" apply false
}

allprojects {
    group = "com.cl3t4p"
    version = "2.3.0"

    repositories {
        mavenCentral()
    }
}

val copyArtifacts by tasks.registering(Copy::class) {
    dependsOn(":client:core:shadowJar", ":client:boot:shadowJar", ":migrator:jar")
    from(project(":client:core").tasks.named("shadowJar"))
    from(project(":client:boot").tasks.named("shadowJar"))
    from(project(":migrator").tasks.named("jar"))
    into(layout.buildDirectory.dir("libs"))
}

tasks.register("shadowJar") {
    dependsOn(copyArtifacts)
}

tasks.assemble {
    dependsOn(copyArtifacts)
}
