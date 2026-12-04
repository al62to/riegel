// Erfundenes Beispiel: Gemini ohne Konfiguration.
import { GoogleGenerativeAI } from "@google/generative-ai";

const genAI = new GoogleGenerativeAI(process.env.BEISPIEL_SCHLUESSEL as string);

export async function frage(text: string): Promise<string> {
  const model = genAI.getGenerativeModel({ model: "gemini-2.5-flash" });
  const ergebnis = await model.generateContent(text);
  return ergebnis.response.text();
}
