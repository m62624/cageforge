plugins {
    application
}

group = "ai.cageforge.smoke"
version = "0.0.0"

java {
    toolchain { languageVersion.set(JavaLanguageVersion.of(17)) }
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

if (System.getProperty("os.name").startsWith("Windows")) {
    val source = layout.projectDirectory.file("../../../../../ci/bindings/binding-process-fixture.rs")
    val binary = layout.buildDirectory.file("fixtures/binding-process.exe")
    val compileFixture by tasks.registering(Exec::class) {
        inputs.file(source)
        outputs.file(binary)
        doFirst { binary.get().asFile.parentFile.mkdirs() }
        commandLine("rustc", "--edition=2024", source.asFile, "-o", binary.get().asFile)
    }
    tasks.named<JavaExec>("run") {
        dependsOn(compileFixture)
        args(binary.get().asFile.absolutePath)
    }
}
