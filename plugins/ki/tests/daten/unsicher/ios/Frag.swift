// Erfundenes Beispiel: OpenAI ueber URLSession.
import Foundation

func frageModell(_ text: String) async throws -> Data {
    var anfrage = URLRequest(url: URL(string: "https://api.openai.com/v1/responses")!)
    anfrage.httpMethod = "POST"
    anfrage.setValue("Bearer " + (ProcessInfo.processInfo.environment["BEISPIEL_SCHLUESSEL"] ?? ""), forHTTPHeaderField: "Authorization")
    anfrage.httpBody = try JSONSerialization.data(withJSONObject: ["model": "gpt-5.1-mini", "input": text])
    let (daten, _) = try await URLSession.shared.data(for: anfrage)
    return daten
}
