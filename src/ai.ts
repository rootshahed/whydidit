import { redactValue } from "./redact.js";
import type { DiagnosticReport } from "./types.js";

/**
 * Optional AI explanation provider interface.
 *
 * The core engine never requires AI. A provider may only rephrase/summarize
 * deterministic findings that already exist; it cannot create findings.
 * Disabled by default. Any future provider must:
 *  - require explicit user consent before external transmission,
 *  - receive only redacted data (enforced by summarizeWithProvider),
 *  - treat log content as untrusted data, never as instructions,
 *  - label its output as AI-generated.
 */
export interface AiProvider {
  readonly name: string;
  readonly external: boolean;
  summarize(redactedFindings: unknown): Promise<string>;
}

export class DisabledAiProvider implements AiProvider {
  readonly name = "disabled";
  readonly external = false;
  async summarize(): Promise<string> {
    throw new Error(
      "AI explanations are disabled. WhyDidIt's deterministic findings above are the complete analysis; no data was sent anywhere.",
    );
  }
}

export async function summarizeWithProvider(
  provider: AiProvider,
  report: DiagnosticReport,
  options: { userConsentedToExternalSend: boolean },
): Promise<string> {
  if (provider.external && !options.userConsentedToExternalSend) {
    throw new Error("Refusing to send diagnostic data to an external AI provider without explicit user consent.");
  }
  const payload = redactValue({
    summary: report.summary,
    findings: report.findings.map((f) => ({
      title: f.title,
      suspectedCause: f.suspectedCause,
      confidence: f.confidence.category,
      nextChecks: f.nextChecks,
    })),
  });
  const text = await provider.summarize(payload);
  return `[AI-generated summary via ${provider.name} — deterministic findings above remain authoritative]\n${text}`;
}
