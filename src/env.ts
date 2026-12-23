import type { Exposure } from "zknight-sdk";

/** The settings that point a tool at the proxy, as `zknight env` prints them. */

/** A model as `GET /v1/models` lists it. */
export type Listed = { id: string; name?: string; type?: string; context_length?: number; pricing?: { input?: number; output?: number }; exposure?: unknown };

/** The models the printed settings use as an example. */
export type Example = { id: string; small: string; name: string; context: number };
const EXAMPLE: Example = { id: "anthropic/claude-fable-5.2", small: "anthropic/claude-haiku-4.5", name: "Claude Fable 5.2", context: 200000 };
/** Coding models to suggest with zero retention, in order of preference. No Claude model offers it. */
const ZERO_RETENTION_EXAMPLES = ["qwen/qwen3-coder-next", "moonshotai/kimi-k2.7-code", "z-ai/glm-4.7"];

/** An example the listed models can serve: a preferred one, else the first. */
export function exampleFrom(listed: Listed[]): Example {
  // The settings are run by a shell (`eval "$(zknight env claude)"`), so an ID with anything else in it is not printed, and neither is a context length that is not a number.
  const plain = listed.filter(entry => /^[\w.:/-]+$/.test(entry.id) && (entry.type ?? "chat") === "chat");
  const model = ZERO_RETENTION_EXAMPLES.map(id => plain.find(entry => entry.id === id)).find(Boolean) ?? plain[0];
  if (!model) throw new Error("The gateway lists no model to suggest. Pick one with `zknight models`.");
  return { id: model.id, small: model.id, name: model.name ?? model.id, context: Number.isSafeInteger(model.context_length) ? model.context_length! : 128000 };
}

/**
 * What `zknight env` prints. With an exposure level, the tool is also told to state it on every request, so the setting
 * holds when the proxy was started without it.
 */
export function envLines(tool: string, port: number, secret: string, { example = EXAMPLE, exposure = "standard" as Exposure } = {}): string[] {
  const base = `http://127.0.0.1:${port}`;
  const list = exposure === "standard" ? "zknight models" : `zknight models --exposure ${exposure}`;
  if (tool === "claude") {
    return [
      `export ANTHROPIC_BASE_URL=${base}`,
      `export ANTHROPIC_AUTH_TOKEN=${secret}`,
      `# Pick models ${exposure === "standard" ? "the gateway serves" : `that offer ${exposure}`} (see \`${list}\`), for example:`,
      `export ANTHROPIC_MODEL=${example.id}`,
      `export ANTHROPIC_DEFAULT_HAIKU_MODEL=${example.small}`,
      ...(exposure === "standard" ? [] : [
        `# Asks for ${exposure} on every request, also when the proxy runs without --exposure.`,
        `export ANTHROPIC_CUSTOM_HEADERS="ZKnight-Exposure: ${exposure}"`,
        "# The model's context length, which Claude Code does not know for models other than Claude.",
        `export CLAUDE_CODE_MAX_CONTEXT_TOKENS=${example.context}`,
      ]),
      "# A smaller output cap means fewer tokens set aside per request; the change comes back either way.",
      "export CLAUDE_CODE_MAX_OUTPUT_TOKENS=8192",
    ];
  }
  if (tool === "opencode") {
    const short = example.id.split("/").at(-1)!;
    const config = {
      $schema: "https://opencode.ai/config.json",
      providers: {
        "zknight-relay": {
          name: "ZKnight through the relay",
          env: ["ZKNIGHT_PROXY_SECRET"],
          package: "@opencode/ai/providers/openai-compatible",
          settings: { baseURL: `${base}/v1` },
          ...(exposure === "standard" ? {} : { headers: { "ZKnight-Exposure": exposure } }),
          models: {
            [short]: { name: example.name, modelID: example.id, limit: { context: example.context, output: 8192 } },
          },
        },
      },
      model: `zknight-relay/${short}`,
    };
    return [
      "# 1. In the shell you start OpenCode from:",
      `export ZKNIGHT_PROXY_SECRET=${secret}`,
      `# 2. Merge this into opencode.json. Add models from \`${list}\` the same way.`,
      JSON.stringify(config, null, 2),
    ];
  }
  throw new Error("Choose claude or opencode.");
}
