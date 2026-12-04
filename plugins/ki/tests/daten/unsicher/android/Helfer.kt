// Erfundenes Beispiel: Mistral ueber HTTP, ohne Grenzen.
package beispiel

import okhttp3.OkHttpClient
import okhttp3.Request

class Helfer(private val http: OkHttpClient) {
    fun frage(text: String): String {
        val anfrage = Request.Builder()
            .url("https://api.mistral.ai/v1/chat/completions")
            .header("Authorization", "Bearer " + System.getenv("BEISPIEL_SCHLUESSEL"))
            .post(okhttp3.RequestBody.create(null, """{"model":"mistral-large-latest","messages":[{"role":"user","content":"$text"}]}"""))
            .build()
        return http.newCall(anfrage).execute().body!!.string()
    }
}
