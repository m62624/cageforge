// SPDX-License-Identifier: Apache-2.0

package ai.cageforge

import java.lang.reflect.Modifier
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.CompletableFuture
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class CommandApiTest {
    @Test
    fun durationsHaveAnExactMillisecondRepresentation() {
        assertEquals(1L, Duration.ofMillis(1).exactMillis())
        assertEquals(Long.MAX_VALUE, Duration.ofMillis(Long.MAX_VALUE).exactMillis())
        assertEquals(0L, Duration.ZERO.exactMillis(allowZero = true))
        listOf(Duration.ZERO, Duration.ofMillis(-1), Duration.ofNanos(1), Duration.ofNanos(1_000_001), Duration.ofSeconds(Long.MAX_VALUE))
            .forEach { value ->
                assertFailsWith<CageforgeConfigurationException> { Cageforge.builder().approval(PermissionMode.ON_DEMAND, value) }
            }
    }

    @Test
    fun oneShotAdmitsOneConcurrentConsumer() {
        val used = AtomicBoolean()
        val results =
            List(20) {
                CompletableFuture.supplyAsync { runCatching { used.consumeOnce() } }
            }.map { it.join() }
        assertEquals(1, results.count { it.isSuccess })
        assertTrue(results.filter { it.isFailure }.all { it.exceptionOrNull() is CageforgeLaunchException })
    }

    @Test
    fun snapshotsKeepWithdrawalsAndNativeCodes() {
        val change = listOf("path", "a", "read-write", "read", "domain", "example.org:443", "allow", "deny").changes()
        assertEquals(PermissionChange.Filesystem(Path.of("a"), Access.READ_WRITE, Access.READ), change.first())
        assertEquals(PermissionChange.Domain("example.org:443", DomainAccess.ALLOW, DomainAccess.DENY), change.last())
        val details =
            Diagnostic(
                arrayOf("code", "category", "stage", "", "", "", "native", "win32", "4294967295", "", "cause", "setup", "source", "detail"),
            )
        assertEquals(4_294_967_295L, details.nativeFacts.single().code)
        assertEquals("source", details.causes.single().code)
    }

    @Test
    fun compiledBridgeMatchesEveryRustExport() {
        assertFalse(Modifier.isPublic(NativeBridge::class.java.modifiers))
        val exports = mutableMapOf<String, List<String>>()
        val function =
            Regex("""extern "system" fn Java_ai_cageforge_NativeBridge_(\w+)(?:<[^>]*>)?\s*\(([^)]*)\)\s*(?:->\s*([\w:]+))?\s*\{""")
        val getter = Regex("""permission_request_string_getter!\(\s*Java_ai_cageforge_NativeBridge_(\w+),""")
        val files = Files.list(Path.of("../src")).use { paths -> paths.filter { it.toString().endsWith(".rs") }.toList() }
        for (file in files) {
            val rust = Files.readString(file)
            for (match in function.findAll(rust)) {
                val (name, arguments, result) = match.destructured
                val parameters =
                    arguments.replace(Regex("<'[^>]+>>?"), "").split(',').filter { it.isNotBlank() }
                        .map { it.substringAfterLast(':').trim() }
                assertEquals(listOf("EnvUnowned", "JClass"), parameters.take(2), name)
                exports[name] = parameters.drop(2) + result.substringAfterLast(':').ifEmpty { "void" }
            }
            for (match in getter.findAll(rust)) {
                exports[match.groupValues[1]] = listOf("jlong", "jstring")
            }
        }
        val java = NativeBridge::class.java.declaredMethods.filter { Modifier.isNative(it.modifiers) }
        assertEquals(java.map { it.name }.toSet(), exports.keys)
        for (method in java) {
            assertTrue(Modifier.isStatic(method.modifiers))
            val returnType =
                when (method.returnType) {
                    String::class.java -> "jstring"
                    Array<String>::class.java -> "jobjectArray"
                    ByteArray::class.java -> "jbyteArray"
                    else -> jniType(method.returnType)
                }
            val signature = method.parameterTypes.map { jniType(it) } + returnType
            assertEquals(signature, exports[method.name], method.name)
        }
    }

    private fun jniType(type: Class<*>): String =
        when (type) {
            Integer.TYPE -> "jint"
            java.lang.Long.TYPE -> "jlong"
            java.lang.Boolean.TYPE -> "jboolean"
            Void.TYPE -> "void"
            String::class.java -> "JString"
            Array<String>::class.java -> "JObjectArray"
            ByteArray::class.java -> "JByteArray"
            NativeBridge.Options::class.java -> "JObject"
            Output::class.java, ProcessResult::class.java -> "jobject"
            else -> error("Unknown JNI type: $type")
        }
}
