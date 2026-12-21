import { describe, expect, it } from "vitest";
import { ZKnight, type Redaction } from "zknight-sdk";
import { REDACTION_NOTE, Redactor } from "zknight-sdk/redact";
import { API_KEY } from "./support/fake-gateway.js";

// Made up for these tests; the card's check digit was computed with a separate Luhn implementation.
const CARD = "4526 0181 5908 3012";
const IBAN = "GB29NWBK60161331926819";
const TERM = "Acme Corp";

type Seen = { url: string; body: string };

/** A fetch that records each request and answers from a script. */
function scripted(...answers: (() => Response)[]) {
  const seen: Seen[] = [];
  const fetcher = async (input: string | URL | Request, init?: RequestInit) => {
    const request = new Request(input, init);
    seen.push({ url: request.url, body: await request.text() });
    const next = answers.shift();
    if (!next) throw new Error("No more answers scripted.");
    return next();
  };
  return { seen, fetcher };
}

const json = (body: unknown, status = 200) => () => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", "x-request-id": "req_r" } });
const sse = (events: unknown[], size = 7) => () => {
  const bytes = new TextEncoder().encode(events.map(event => `data: ${typeof event === "string" ? event : JSON.stringify(event)}\n\n`).join(""));
  return new Response(new ReadableStream<Uint8Array>({
    start(controller) {
      for (let at = 0; at < bytes.length; at += size) controller.enqueue(bytes.slice(at, at + size));
      controller.close();
    },
  }), { headers: { "content-type": "text/event-stream", "x-request-id": "req_s" } });
};

const question = { model: "m", messages: [{ role: "user" as const, content: `Refund ${CARD} to ${IBAN} for ${TERM}.` }] };
const completion = (content: string) => ({ id: "c", object: "chat.completion", created: 1, model: "m", choices: [{ index: 0, message: { role: "assistant", content }, finish_reason: "stop" }] });
const VALUES = [CARD, IBAN, TERM];
const leaks = (body: string) => VALUES.filter(value => body.includes(value) || body.includes(value.replace(/ /g, "")));

describe("the client's redact option", () => {
  it("is off by default: the request goes as written", async () => {
    const { seen, fetcher } = scripted(json(completion("ok")));
    await new ZKnight({ apiKey: API_KEY, fetch: fetcher }).chat.completions.create(question);
    expect(JSON.parse(seen[0]!.body)).toEqual(question);
  });

  it("sends placeholders and the note, puts the values back in the answer, and leaves params unchanged", async () => {
    const { seen, fetcher } = scripted(json(completion("Refunded [REDACTED_CARD_1] to [REDACTED_IBAN_1] for [REDACTED_TERM_1].")));
    const reported: { redacted: readonly Redaction[]; path: string }[] = [];
    const client = new ZKnight({ apiKey: API_KEY, fetch: fetcher, redact: { terms: [TERM], onRedact: (redacted, request) => reported.push({ redacted, path: request.path }) } });
    const before = JSON.stringify(question);
    const reply = await client.chat.completions.create(question);
    expect(JSON.stringify(question)).toBe(before);
    expect(leaks(seen[0]!.body)).toEqual([]);
    const sent = JSON.parse(seen[0]!.body);
    expect(sent.messages[0]).toEqual({ role: "system", content: REDACTION_NOTE });
    expect(sent.messages[1].content).toBe("Refund [REDACTED_CARD_1] to [REDACTED_IBAN_1] for [REDACTED_TERM_1].");
    expect(reply.choices[0]!.message.content).toBe(`Refunded ${CARD} to ${IBAN} for ${TERM}.`);
    expect(reported).toHaveLength(1);
    expect(reported[0]!.path).toBe("/chat/completions");
    expect(leaks(JSON.stringify(reported))).toEqual([]);
    expect(reported[0]!.redacted.map(r => r.kind)).toEqual(["card", "iban", "term"]);
  });

  it("can be turned on, changed or turned off for one request", async () => {
    const { seen, fetcher } = scripted(json(completion("a")), json(completion("b")), json(completion("c")));
    const plain = new ZKnight({ apiKey: API_KEY, fetch: fetcher });
    await plain.chat.completions.create(question, { redact: true });
    expect(leaks(seen[0]!.body)).toEqual([TERM]); // no terms listed: only patterns
    await plain.chat.completions.create(question, { redact: { kinds: ["iban"], terms: [TERM] } });
    expect(leaks(seen[1]!.body)).toEqual([CARD]);
    const redacting = new ZKnight({ apiKey: API_KEY, fetch: fetcher, redact: true });
    await redacting.chat.completions.create(question, { redact: false });
    expect(JSON.parse(seen[2]!.body)).toEqual(question);
  });

  it("keeps the client's other options when one request changes some", async () => {
    const { seen, fetcher } = scripted(json(completion("a")), json(completion("b")));
    const reported: string[] = [];
    const client = new ZKnight({ apiKey: API_KEY, fetch: fetcher, redact: { terms: [TERM], onRedact: redacted => reported.push(...redacted.map(r => r.kind)) } });
    await client.chat.completions.create(question, { redact: { kinds: ["card"] } });
    expect(leaks(seen[0]!.body)).toEqual([IBAN]);
    expect(reported).toEqual(["card", "term"]);
    await client.chat.completions.create(question, { redact: { terms: [] } });
    expect(leaks(seen[1]!.body)).toEqual([TERM]);
  });

  it("sends the same redacted bytes on every retry", async () => {
    const { seen, fetcher } = scripted(json({ error: { message: "slow down", code: "rate_limited" } }, 429), json(completion("ok")));
    await new ZKnight({ apiKey: API_KEY, fetch: fetcher, redact: true, maxRetries: 1 }).chat.completions.create(question);
    expect(seen).toHaveLength(2);
    expect(seen[1]!.body).toBe(seen[0]!.body);
    expect(leaks(seen[0]!.body)).toEqual([TERM]);
  });

  it("covers Messages, token counts, Responses and embeddings, and leaves GET requests alone", async () => {
    const { seen, fetcher } = scripted(
      json({ id: "m", type: "message", role: "assistant", content: [{ type: "text", text: "[REDACTED_CARD_1]" }], model: "m", stop_reason: "end_turn" }),
      json({ input_tokens: 9 }),
      json({ id: "r", object: "response", output: [{ type: "message", content: [{ type: "output_text", text: "[REDACTED_IBAN_1]" }] }] }),
      json({ object: "list", data: [] }),
      json({ object: "list", data: [] }),
    );
    const client = new ZKnight({ apiKey: API_KEY, fetch: fetcher, redact: { terms: [TERM] } });
    const message = await client.messages.create({ model: "m", max_tokens: 10, system: "Be brief.", messages: question.messages });
    expect((message.content[0] as { text: string }).text).toBe(CARD);
    expect(JSON.parse(seen[0]!.body).system).toBe(`Be brief.\n\n${REDACTION_NOTE}`);
    await client.messages.countTokens({ model: "m", messages: question.messages });
    const response = await client.responses.create({ model: "m", input: `Pay ${IBAN}` });
    expect(JSON.stringify(response)).toContain(IBAN);
    expect(JSON.parse(seen[2]!.body).instructions).toBe(REDACTION_NOTE);
    await client.embeddings.create({ model: "e", input: [`${TERM} invoice`] });
    for (const request of seen.slice(0, 4)) expect(leaks(request.body)).toEqual([]);
    await client.models.list();
    expect(seen[4]!.body).toBe("");
  });

  it("redacts before the relay's fetch sees the request", async () => {
    const { seen, fetcher } = scripted(json(completion("[REDACTED_TERM_1]")));
    const client = new ZKnight({ relay: { fetch: fetcher }, redact: { terms: [TERM] } });
    const reply = await client.chat.completions.create(question);
    expect(leaks(seen[0]!.body)).toEqual([]);
    expect(reply.choices[0]!.message.content).toBe(TERM);
  });

  it("refuses a bad term when the client is made, before anything is sent", () => {
    expect(() => new ZKnight({ apiKey: API_KEY, redact: { terms: ["x"] } })).toThrow(/too short/);
  });
});

describe("streamed answers", () => {
  const client = (fetcher: ReturnType<typeof scripted>["fetcher"]) => new ZKnight({ apiKey: API_KEY, fetch: fetcher, redact: { terms: [TERM] } });
  const answerText = "Refunded [REDACTED_CARD_1] to [REDACTED_IBAN_1] for [REDACTED_TERM_1].";
  const restoredText = `Refunded ${CARD} to ${IBAN} for ${TERM}.`;

  it("put values back in Anthropic text and tool input cut at every point", async () => {
    const input = '{"iban": "[REDACTED_IBAN_1]", "card": "[REDACTED_CARD_1]"}';
    for (let cut = 0; cut <= answerText.length; cut++) {
      const inputCut = Math.min(cut, input.length);
      const events = [
        { type: "message_start", message: { id: "m", type: "message", role: "assistant", content: [], model: "m" } },
        { type: "content_block_start", index: 0, content_block: { type: "text", text: "" } },
        { type: "content_block_delta", index: 0, delta: { type: "text_delta", text: answerText.slice(0, cut) } },
        { type: "content_block_delta", index: 0, delta: { type: "text_delta", text: answerText.slice(cut) } },
        { type: "content_block_stop", index: 0 },
        { type: "content_block_start", index: 1, content_block: { type: "tool_use", id: "t", name: "pay", input: {} } },
        { type: "content_block_delta", index: 1, delta: { type: "input_json_delta", partial_json: input.slice(0, inputCut) } },
        { type: "content_block_delta", index: 1, delta: { type: "input_json_delta", partial_json: input.slice(inputCut) } },
        { type: "content_block_stop", index: 1 },
        { type: "message_stop" },
      ];
      const { fetcher } = scripted(sse(events, 5));
      const stream = await client(fetcher).messages.create({ model: "m", max_tokens: 50, messages: question.messages, stream: true });
      let text = "";
      let json = "";
      for await (const event of stream) {
        if (event.type !== "content_block_delta") continue;
        const delta = event.delta as { text?: string; partial_json?: string };
        text += delta.text ?? "";
        json += delta.partial_json ?? "";
      }
      expect(text).toBe(restoredText);
      expect(JSON.parse(json)).toEqual({ iban: IBAN, card: CARD });
    }
  });

  it("put values back in Chat Completions content and tool arguments, finished by the last chunk", async () => {
    const args = JSON.stringify({ memo: "[REDACTED_TERM_1]" });
    const chunk = (delta: unknown, finish: string | null = null) => ({ id: "c", object: "chat.completion.chunk", created: 1, model: "m", choices: [{ index: 0, delta, finish_reason: finish }] });
    const events = [
      chunk({ role: "assistant", content: answerText.slice(0, 20) }),
      chunk({ content: answerText.slice(20, 41) }),
      chunk({ content: answerText.slice(41) }),
      chunk({ tool_calls: [{ index: 0, id: "t", type: "function", function: { name: "pay", arguments: args.slice(0, 15) } }] }),
      chunk({ tool_calls: [{ index: 0, function: { arguments: args.slice(15) } }] }),
      chunk({}, "stop"),
      "[DONE]",
    ];
    const { fetcher } = scripted(sse(events, 11));
    const stream = await client(fetcher).chat.completions.create({ ...question, stream: true });
    let content = "";
    let toolArgs = "";
    for await (const part of stream) {
      const delta = part.choices[0]?.delta as { content?: string; tool_calls?: { function?: { arguments?: string } }[] } | undefined;
      content += delta?.content ?? "";
      toolArgs += delta?.tool_calls?.map(call => call.function?.arguments ?? "").join("") ?? "";
    }
    expect(content).toBe(restoredText);
    expect(JSON.parse(toolArgs)).toEqual({ memo: TERM });
  });

  it("put values back in Responses deltas and the done event", async () => {
    const events = [
      { type: "response.output_text.delta", item_id: "i", output_index: 0, content_index: 0, delta: answerText.slice(0, 30) },
      { type: "response.output_text.delta", item_id: "i", output_index: 0, content_index: 0, delta: answerText.slice(30) },
      { type: "response.output_text.done", item_id: "i", output_index: 0, content_index: 0, text: answerText },
      { type: "response.completed", response: { id: "r", output: [] } },
    ];
    const { fetcher } = scripted(sse(events, 4));
    const stream = await client(fetcher).responses.create({ model: "m", input: question.messages[0]!.content, stream: true });
    let deltas = "";
    let done = "";
    for await (const event of stream) {
      const item = event as { type: string; delta?: string; text?: string };
      if (item.type === "response.output_text.delta") deltas += item.delta ?? "";
      if (item.type === "response.output_text.done") done = item.text ?? "";
    }
    expect(deltas).toBe(restoredText);
    expect(done).toBe(restoredText);
  });

  it("flush text held back when a stream ends without closing its block", async () => {
    const prepared = new Redactor({ terms: [TERM] }).prepare({ messages: [{ role: "user", content: TERM }] }, "/v1/messages");
    const body = sse([{ type: "content_block_delta", index: 0, delta: { type: "text_delta", text: "for [REDACTED_TERM" } }], 3)().body!;
    const out = await new Response(prepared.answers.stream(body)).text();
    const text = out.split("\n").filter(line => line.startsWith("data: ")).map(line => JSON.parse(line.slice(6)).delta.text).join("");
    expect(text).toBe("for [REDACTED_TERM");
  });
});
