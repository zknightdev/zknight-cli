import { describe, expect, it } from "vitest";
import { StreamMap } from "zknight-sdk/redact";
import { Scrubber } from "../src/scrub.js";

const mac = Scrubber.forMachine({ home: "/Users/alice", host: "Alices-MacBook-Pro.local", platform: "darwin" });
const enc = (value: unknown) => new TextEncoder().encode(typeof value === "string" ? value : JSON.stringify(value));
const dec = (bytes: Uint8Array) => new TextDecoder().decode(bytes);

/** Sends `text` through the answer stream in small byte pieces and returns what comes out. */
async function through(scrub: Scrubber, text: string, size = 7): Promise<string> {
  const bytes = enc(text);
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      for (let at = 0; at < bytes.length; at += size) controller.enqueue(bytes.slice(at, at + size));
      controller.close();
    },
  });
  return new Response(scrub.answerStream(stream)).text();
}

const events = (sse: string) =>
  sse.split("\n\n").filter(Boolean).map(event => {
    const data = event.split("\n").find(line => line.startsWith("data: "))?.slice(6) ?? "";
    return data === "[DONE]" ? "[DONE]" : (JSON.parse(data) as Record<string, any>);
  });
const sse = (list: unknown[]) => `${list.map(item => (typeof item === "string" ? item : `data: ${JSON.stringify(item)}`)).join("\n\n")}\n\n`;

describe("scrub", () => {
  it("replaces the home folder, Claude Code's project folders and the host name where they stand on their own", () => {
    const text = mac.out.text;
    expect(text.apply("Working directory: /Users/alice/proj")).toBe("Working directory: /Users/user/proj");
    expect(text.apply("cd /Users/alice")).toBe("cd /Users/user");
    expect(text.apply("It is in /Users/alice.")).toBe("It is in /Users/user.");
    expect(text.apply("/Users/alicex/a and /Users/alice-old")).toBe("/Users/alicex/a and /Users/alice-old");
    expect(text.apply("/Users/alice/.claude/projects/-Users-alice-proj/memory")).toBe("/Users/user/.claude/projects/-Users-user-proj/memory");
    expect(text.apply("alice@Alices-MacBook-Pro ~ % ping Alices-MacBook-Pro.local")).toBe("alice@zknight-host ~ % ping zknight-host");
    expect(text.apply("My-Alices-MacBook-Pro")).toBe("My-Alices-MacBook-Pro");
    expect(mac.in.text.apply("/Users/user/proj and -Users-user-proj on zknight-host")).toBe("/Users/alice/proj and -Users-alice-proj on Alices-MacBook-Pro.local");
  });

  it("scrubs a Claude Code request and removes its client identifiers", () => {
    const body = {
      model: "m",
      metadata: { user_id: "user_abc_account_1_session_2" },
      system: [{ type: "text", text: "<env>\nWorking directory: /Users/alice/proj\n</env>" }],
      messages: [
        { role: "user", content: [{ type: "image", source: { type: "base64", media_type: "image/png", data: "/Users/alice" } }, { type: "text", text: "Fix /Users/alice/proj/a.ts" }] },
        { role: "assistant", content: [{ type: "tool_use", id: "t", name: "Read", input: { file_path: "/Users/alice/proj/a.ts" } }] },
        { role: "user", content: [{ type: "tool_result", tool_use_id: "t", content: "1\tconst home = '/Users/alice';" }] },
      ],
    };
    const sent = JSON.parse(dec(mac.request(enc(body))));
    expect(sent.metadata).toBeUndefined();
    expect(sent.system[0].text).toBe("<env>\nWorking directory: /Users/user/proj\n</env>");
    expect(sent.messages[0].content[0].source.data).toBe("/Users/alice");
    expect(sent.messages[0].content[1].text).toBe("Fix /Users/user/proj/a.ts");
    expect(sent.messages[1].content[0].input.file_path).toBe("/Users/user/proj/a.ts");
    expect(sent.messages[2].content[0].content).toBe("1\tconst home = '/Users/user';");
  });

  it("keeps other metadata, removes the OpenAI identifiers, and leaves a clean body byte for byte", () => {
    const sent = JSON.parse(dec(mac.request(enc({ metadata: { user_id: "u", tag: "x" }, user: "u-1", safety_identifier: "s-1", messages: [] }))));
    expect(sent).toEqual({ metadata: { tag: "x" }, messages: [] });
    const clean = enc('{"model":"m",  "messages":[{"role":"user","content":"hi"}]}');
    expect(mac.request(clean)).toBe(clean);
    const notJson = enc("not json");
    expect(mac.request(notJson)).toBe(notJson);
  });

  it("maps Windows paths, also inside JSON tool arguments", () => {
    const win = Scrubber.forMachine({ home: "C:\\Users\\alice", host: "DESKTOP-1A2B3C", platform: "win32" });
    expect(win.out.text.apply("C:\\Users\\alice\\proj and C:/Users/alice/proj")).toBe("C:\\Users\\user\\proj and C:/Users/user/proj");
    const body = { messages: [{ role: "assistant", tool_calls: [{ id: "c", type: "function", function: { name: "read", arguments: JSON.stringify({ path: "C:\\Users\\alice\\a.txt" }) } }] }] };
    const sent = JSON.parse(dec(win.request(enc(body))));
    expect(JSON.parse(sent.messages[0].tool_calls[0].function.arguments).path).toBe("C:\\Users\\user\\a.txt");
    expect(win.in.json.apply(JSON.stringify({ path: "C:\\Users\\user\\b.txt" }))).toBe(JSON.stringify({ path: "C:\\Users\\alice\\b.txt" }));
  });

  it("does nothing for a home folder already named user", () => {
    const plain = Scrubber.forMachine({ home: "/home/user", host: "localhost", platform: "linux" });
    expect(plain.replaced).toEqual([]);
    expect(plain.out.text.apply("/home/user/x")).toBe("/home/user/x");
  });

  it("puts details back in text cut at any two points", () => {
    const full = "Read /Users/user/proj/a.ts, /Users/username, -Users-user-proj and zknight-host. Done /Users/user";
    const expected = mac.in.text.apply(full);
    expect(expected).toBe("Read /Users/alice/proj/a.ts, /Users/username, -Users-alice-proj and Alices-MacBook-Pro.local. Done /Users/alice");
    for (let i = 0; i <= full.length; i++) {
      for (let j = i; j <= full.length; j++) {
        const stream = new StreamMap(mac.in.text);
        expect(stream.push(full.slice(0, i)) + stream.push(full.slice(i, j)) + stream.push(full.slice(j)) + stream.flush()).toBe(expected);
      }
    }
  });

  it("maps a streamed Anthropic answer, text and tool input, before each block ends", async () => {
    const delta = (index: number, type: string, field: string, value: string) => `event: content_block_delta\ndata: ${JSON.stringify({ type: "content_block_delta", index, delta: { type, [field]: value } })}`;
    const answer = sse([
      `event: message_start\ndata: ${JSON.stringify({ type: "message_start", message: { id: "m", content: [] } })}`,
      `event: content_block_start\ndata: ${JSON.stringify({ type: "content_block_start", index: 0, content_block: { type: "text", text: "" } })}`,
      delta(0, "text_delta", "text", "Café: open /Users/us"),
      delta(0, "text_delta", "text", "er/proj/a."),
      delta(0, "text_delta", "text", "ts or /Users/user"),
      `event: content_block_stop\ndata: ${JSON.stringify({ type: "content_block_stop", index: 0 })}`,
      `event: content_block_start\ndata: ${JSON.stringify({ type: "content_block_start", index: 1, content_block: { type: "tool_use", id: "t", name: "Read", input: {} } })}`,
      delta(1, "input_json_delta", "partial_json", '{"file_path": "/Users/u'),
      delta(1, "input_json_delta", "partial_json", 'ser/proj/a.ts"}'),
      `event: content_block_stop\ndata: ${JSON.stringify({ type: "content_block_stop", index: 1 })}`,
      `event: message_stop\ndata: ${JSON.stringify({ type: "message_stop" })}`,
    ]);
    const out = events(await through(mac, answer)) as Record<string, any>[];
    const blockText = (index: number, field: string) => out.filter(e => e.type === "content_block_delta" && e.index === index).map(e => e.delta[field]).join("");
    expect(blockText(0, "text")).toBe("Café: open /Users/alice/proj/a.ts or /Users/alice");
    expect(blockText(1, "partial_json")).toBe('{"file_path": "/Users/alice/proj/a.ts"}');
    const firstStop = out.findIndex(e => e.type === "content_block_stop");
    const lastDelta0 = out.map((e, at) => (e.type === "content_block_delta" && e.index === 0 ? at : -1)).filter(at => at >= 0).pop()!;
    expect(lastDelta0).toBeLessThan(firstStop);
    expect(out.at(-1)).toMatchObject({ type: "message_stop" });
  });

  it("maps a streamed Chat Completions answer and finishes held text with the last chunk", async () => {
    const chunk = (delta: unknown, finish: string | null = null) => ({ id: "c1", object: "chat.completion.chunk", model: "m", choices: [{ index: 0, delta, finish_reason: finish }] });
    const answer = sse([
      chunk({ role: "assistant", content: "See /Users/us" }),
      chunk({ content: "er" }),
      chunk({ tool_calls: [{ index: 0, id: "t", type: "function", function: { name: "read", arguments: '{"p":"/Users/' } }] }),
      chunk({ tool_calls: [{ index: 0, function: { arguments: 'user/y"}' } }] }),
      chunk({}, "stop"),
      "data: [DONE]",
    ]);
    const out = events(await through(mac, answer, 5));
    const chunks = out.filter(e => e !== "[DONE]") as Record<string, any>[];
    const content = chunks.map(c => c.choices[0].delta.content ?? "").join("");
    const args = chunks.flatMap(c => c.choices[0].delta.tool_calls ?? []).map((call: any) => call.function?.arguments ?? "").join("");
    expect(content).toBe("See /Users/alice");
    expect(args).toBe('{"p":"/Users/alice/y"}');
    expect(out.at(-1)).toBe("[DONE]");
  });

  it("maps a streamed Responses answer, and the done event's full text", async () => {
    const base = { item_id: "i", output_index: 0, content_index: 0 };
    const answer = sse([
      `event: response.output_text.delta\ndata: ${JSON.stringify({ type: "response.output_text.delta", ...base, delta: "at /Users/us" })}`,
      `event: response.output_text.delta\ndata: ${JSON.stringify({ type: "response.output_text.delta", ...base, delta: "er" })}`,
      `event: response.output_text.done\ndata: ${JSON.stringify({ type: "response.output_text.done", ...base, text: "at /Users/user" })}`,
    ]);
    const out = events(await through(mac, answer)) as Record<string, any>[];
    expect(out.filter(e => e.type === "response.output_text.delta").map(e => e.delta).join("")).toBe("at /Users/alice");
    expect(out.at(-1)).toMatchObject({ type: "response.output_text.done", text: "at /Users/alice" });
  });

  it("maps a whole JSON answer", () => {
    const answer = JSON.stringify({ content: [{ type: "tool_use", input: { file_path: "/Users/user/a" } }], choices: [{ message: { tool_calls: [{ function: { arguments: '{"p":"/Users/user/b"}' } }] } }] });
    const back = JSON.parse(mac.answer(answer));
    expect(back.content[0].input.file_path).toBe("/Users/alice/a");
    expect(back.choices[0].message.tool_calls[0].function.arguments).toBe('{"p":"/Users/alice/b"}');
  });
});
