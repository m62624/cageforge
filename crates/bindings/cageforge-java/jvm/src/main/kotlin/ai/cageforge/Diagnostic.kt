// SPDX-License-Identifier: Apache-2.0

package ai.cageforge

/** A classified nested failure. Messages never carry launch arguments. */
data class DiagnosticCause(val category: String, val code: String, val message: String)

/** Keep unsigned OS codes in a Long, including high-bit Windows status values. */
data class NativeDiagnosticFact(val domain: String, val code: Long, val api: String?)

/** Machine-readable fields from a native failure. See CageforgeException.diagnosticJson for the full report. */
class Diagnostic internal constructor(values: Array<String>) {
    val code: String = values[0]
    val category: String = values[1]
    val stage: String = values[2]
    val field: String? = values[3].ifEmpty { null }
    val hint: String? = values[4].ifEmpty { null }
    val operation: String? = values[5].ifEmpty { null }
    val nativeFacts: List<NativeDiagnosticFact>
    val causes: List<DiagnosticCause>

    init {
        val facts = mutableListOf<NativeDiagnosticFact>()
        val nested = mutableListOf<DiagnosticCause>()
        values.drop(6).chunked(4).forEach { (kind, category, code, detail) ->
            when (kind) {
                "native" -> facts.add(NativeDiagnosticFact(category, code.toLong(), detail.ifEmpty { null }))
                "cause" -> nested.add(DiagnosticCause(category, code, detail))
            }
        }
        nativeFacts = facts.toList()
        causes = nested.toList()
    }
}
