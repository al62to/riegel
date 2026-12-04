// Erfundenes Beispiel: Melde-Knopf an der KI-Antwort.
package beispiel

class Melden(private val api: Api) {
    fun zeigeKnopf(): String = "Antwort melden"
    fun senden(id: String) = api.post("/v1/melden", id)
}

interface Api { fun post(pfad: String, inhalt: String) }
