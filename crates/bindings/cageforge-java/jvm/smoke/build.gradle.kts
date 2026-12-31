plugins {
    application
    kotlin("jvm") version "2.1.20"
}

group = "ai.cageforge.smoke"
version = "0.0.0"

java {
    toolchain { languageVersion.set(JavaLanguageVersion.of(17)) }
}

tasks.withType<JavaCompile>().configureEach { options.encoding = "UTF-8" }

sourceSets.main {
    java.srcDir("../../examples")
    kotlin.srcDir("../../examples")
    resources.srcDir("../../../cageforge-bindings-core/tests/fixtures")
}

fun workspaceVersion(manifest: File): String {
    val version =
        Regex("""(?ms)^\[workspace\.package\].*?^version\s*=\s*\"([^\"]+)\"""")
            .find(manifest.readText())
            ?.groupValues
            ?.get(1)
    return version ?: error("workspace package version is missing from ${manifest.path}")
}

val bindingVersion =
    providers.gradleProperty("bindingVersion")
        .orElse(workspaceVersion(file("../../../../../Cargo.toml")))

dependencies {
    implementation(files("../build/libs/cageforge-java-${bindingVersion.get()}.jar"))
    implementation("org.jetbrains.kotlin:kotlin-stdlib:2.1.20")
}

application {
    mainClass.set("ai.cageforge.smoke.Main")
    applicationDefaultJvmArgs = providers.gradleProperty("nativeCache")
        .map { listOf("-Dcageforge.native.cache=$it") }
        .orElse(emptyList())
        .get()
}

val executable = if (System.getProperty("os.name").startsWith("Windows")) "binding-process.exe" else "binding-process"
val source = layout.projectDirectory.file("../../../../../ci/bindings/binding-process-fixture.rs")
val binary = layout.buildDirectory.file("fixtures/$executable")
val compileFixture = tasks.register<Exec>("compileFixture") {
    inputs.file(source)
    outputs.file(binary)
    doFirst { binary.get().asFile.parentFile.mkdirs() }
    commandLine("rustc", "--edition=2024", source.asFile, "-o", binary.get().asFile)
}

tasks.named<JavaExec>("run") {
    dependsOn(compileFixture)
    args(binary.get().asFile.absolutePath)
}

distributions.main {
    contents {
        from(compileFixture) { into("bin") }
    }
}

val generated = layout.buildDirectory.dir("generated/examples")
val generateExamples = tasks.register<Exec>("generateExamples") {
    dependsOn(compileFixture)
    // Recompute the revision even when the JAR's API is unchanged.
    outputs.upToDateWhen { false }
    outputs.dir(generated)
    commandLine(
        "python3", "../../../../../ci/bindings/jvm-examples.py",
        "--generate", generated.get().asFile,
        "--jar", "../build/libs/cageforge-java-${bindingVersion.get()}.jar",
        "--process", binary.get().asFile,
    )
}

sourceSets.main {
    java.srcDir(generated.map { it.dir("java") })
    kotlin.srcDir(generated.map { it.dir("kotlin") })
    resources.srcDir(generated.map { it.dir("resources") })
}

tasks.compileJava { dependsOn(generateExamples) }
tasks.compileKotlin { dependsOn(generateExamples) }
tasks.processResources {
    dependsOn(generateExamples)
    // Only the test consumer gets reference files. The published JAR reads TOML through JNI.
    from("../../../../cageforge-config/templates") {
        include("*.toml")
        into("templates")
    }
}
