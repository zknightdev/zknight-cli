import { describe, expect, it } from "vitest";
import { IBAN_LENGTHS, REDACTION_NOTE, Redactor, Terms, cardIssuer, findSensitive, ibanValid, luhn } from "zknight-sdk/redact";

// Card numbers made up for these tests. Their check digits were computed with a separate Luhn implementation.
const CARDS = {
  visa16: "4526018159083012",
  visa13: "4661318609133",
  visa19: "4909960308246281946",
  mastercard: "5382199351819096",
  mastercard2: "2318378657975432",
  amex: "372319487574919",
  discover: "6011186252760187",
  discover65: "6595559797114710",
  discover19: "6450497465075291704",
  diners: "36342366712762",
  diners300: "30184268465636",
  jcb: "3541212233079244",
  unionpay: "6240268599528908",
  unionpay19: "6278666617603137219",
  mir: "2201590109281595",
};
// Published specimen IBANs (registry and bank documentation examples), checked separately with mod 97.
const IBANS = {
  DE: "DE89370400440532013000",
  GB: "GB29NWBK60161331926819",
  FR: "FR1420041010050500013M02606",
  NL: "NL91ABNA0417164300",
  ES: "ES9121000418450200051332",
  IT: "IT60X0542811101000000123456",
  NO: "NO9386011117947",
  MT: "MT84MALT011000012345MTLCAST001S",
  BR: "BR9700360305000010009795493P1",
  CH: "CH9300762011623852957",
  BE: "BE68539007547034",
};
const printed = (value: string) => value.replace(/(.{4})(?=.)/g, "$1 ");

const found = (text: string, terms: string[] = []) =>
  findSensitive(text, { terms: new Terms(terms) }).map(f => ({ kind: f.kind, text: text.slice(f.start, f.end) }));
const kinds = (text: string, terms: string[] = []) => found(text, terms).map(f => f.kind);

describe("card numbers", () => {
  it("finds each network's numbers, plain, in groups of four with spaces or hyphens, and Amex and Diners groups", () => {
    for (const card of Object.values(CARDS)) {
      expect(luhn(card)).toBe(true);
      expect(cardIssuer(card)).not.toBeNull();
      expect(found(`pay with ${card} today`)).toEqual([{ kind: "card", text: card }]);
    }
    expect(found(`card: ${printed(CARDS.visa16)}.`)).toEqual([{ kind: "card", text: printed(CARDS.visa16) }]);
    const hyphens = printed(CARDS.mastercard).replace(/ /g, "-");
    expect(found(`"number": "${hyphens}"`)).toEqual([{ kind: "card", text: hyphens }]);
    expect(found(`19 digits ${printed(CARDS.visa19)} end`)).toEqual([{ kind: "card", text: printed(CARDS.visa19) }]);
    expect(found("amex 3723 194875 74919")).toEqual([{ kind: "card", text: "3723 194875 74919" }]);
    expect(found("diners 3634 236671 2762")).toEqual([{ kind: "card", text: "3634 236671 2762" }]);
  });

  it("finds a card followed by more groups, such as an expiry date, without them", () => {
    expect(found(`${printed(CARDS.visa16)} 0427 123`)).toEqual([{ kind: "card", text: printed(CARDS.visa16) }]);
  });

  it("finds a card after another number, two cards in a row, and a card after a label", () => {
    const card = (text: string) => ({ kind: "card", text });
    expect(found(`Total 100 ${CARDS.visa16}`)).toEqual([card(CARDS.visa16)]);
    expect(found(`on 2024-05-12 ${CARDS.mastercard}`)).toEqual([card(CARDS.mastercard)]);
    expect(found(`12345 ${printed(CARDS.visa16)}`)).toEqual([card(printed(CARDS.visa16))]);
    expect(found(`${printed(CARDS.visa16)} ${printed(CARDS.mastercard)}`)).toEqual([card(printed(CARDS.visa16)), card(printed(CARDS.mastercard))]);
    expect(found(`card_${CARDS.visa16} No.${CARDS.mastercard} id${CARDS.jcb}`)).toEqual([card(CARDS.visa16), card(CARDS.mastercard), card(CARDS.jcb)]);
  });

  it("finds cards grouped with dots, no-break spaces or double spaces", () => {
    for (const separator of [".", "\u00a0", "  "]) {
      const text = printed(CARDS.visa16).replace(/ /g, separator);
      expect(found(`card ${text} end`)).toEqual([{ kind: "card", text }]);
    }
  });

  it("leaves numbers that fail Luhn, have no issuer prefix, or have the wrong length for their network", () => {
    expect(found("4500474395755130")).toEqual([]); // Luhn fails
    expect(found("9013962459571177 and 1777412154728030")).toEqual([]); // Luhn passes, no issuer
    expect(found("3485280841485259")).toEqual([]); // Amex prefix, 16 digits
    expect(found("52388853933633872")).toEqual([]); // Mastercard prefix, 17 digits
    expect(found(`${CARDS.visa16}7777`)).toEqual([]); // 20 digits are one longer number
  });

  it("leaves timestamps, IDs, phone numbers, floats, hashes, ISBNs and odd groupings", () => {
    const text = [
      "created_at 1734567890123 and snowflake 1137353799075116375",
      "call +1 415 555 0132 or +44 20 7946 0958 or 45 391 4880 3436 467",
      `ratio 0.${CARDS.visa16} and 1,${CARDS.visa16}`,
      `sha a${CARDS.visa16}f and ${CARDS.visa16}abc and ${CARDS.visa16}_old`,
      `v1.${CARDS.visa16} and ${CARDS.visa16}.5 and ${CARDS.visa16},5`,
      "ISBN 978-3-16-148410-0 and 9783161484100",
      "mixed 4526-0181 5908 3012 and 4526 01815 9083 012",
    ].join("\n");
    expect(found(text)).toEqual([]);
  });

  it("leaves published test cards and filler digits, so payment code reads as written", () => {
    expect(found("4242 4242 4242 4242, 4111111111111111, 5555555555554444, 378282246310005, 4000000000000002")).toEqual([]);
    expect(found("4444444444444448 and 4545454545454541")).toEqual([]);
  });

  it("looks only at text: a JSON number in a body is not a string", () => {
    const redactor = new Redactor();
    const body = { messages: [{ role: "user", content: "hi" }], metadata_id: Number(CARDS.visa13) };
    expect(redactor.prepare(body, "/chat/completions").redacted).toEqual([]);
  });
});

describe("IBANs", () => {
  it("finds registered IBANs whole and printed in groups of four, in any case", () => {
    for (const iban of Object.values(IBANS)) {
      expect(ibanValid(iban)).toBe(true);
      expect(found(`send to ${iban}.`)).toEqual([{ kind: "iban", text: iban }]);
      expect(found(`send to ${printed(iban)}, thanks`)).toEqual([{ kind: "iban", text: printed(iban) }]);
    }
    expect(found("iban: de89 3704 0044 0532 0130 00")).toEqual([{ kind: "iban", text: "de89 3704 0044 0532 0130 00" }]);
    for (const separator of ["-", "\u00a0"]) {
      const text = printed(IBANS.DE).replace(/ /g, separator);
      expect(found(`to ${text}.`)).toEqual([{ kind: "iban", text }]);
    }
  });

  it("knows every country's length and checks it", () => {
    expect(Object.keys(IBAN_LENGTHS)).toHaveLength(89);
    expect(IBAN_LENGTHS.NO).toBe(15);
    expect(IBAN_LENGTHS.RU).toBe(33);
    expect(ibanValid("DE8937040044053201300")).toBe(false);
  });

  it("leaves wrong check digits, wrong lengths, unknown countries, BICs and IBAN-shaped parts of longer tokens", () => {
    const text = [
      "DE89370400440532013001",
      "DE893704004405320130",
      "ZZ89370400440532013000",
      "DEUTDEFF500 and NWBKGB2L",
      `X${IBANS.DE} and ${IBANS.DE}X and ${IBANS.DE}_old`,
      "DE89 3704 0044 0532 0130 0012",
      "DE89 3704 0044 05320130 00",
      "AB12CD34EF56AB12CD34EF56 and DE120A3F9B7C1D2E3F4A5B",
    ].join("\n");
    expect(found(text)).toEqual([]);
  });
});

describe("listed terms", () => {
  it("finds whole words and phrases in any case, across white space, with underscores as breaks", () => {
    const terms = ["Acme Corp", "Falcon"];
    expect(found("ACME corp signed. Acme\nCorp too.", terms).map(f => f.text)).toEqual(["ACME corp", "Acme\nCorp"]);
    expect(found("falcon_api, FALCON-v2 and Project Falcon", terms).map(f => f.text)).toEqual(["falcon", "FALCON", "Falcon"]);
    expect(found("Falconer and SuperFalcon", terms)).toEqual([]);
  });

  it("matches a term written composed or decomposed", () => {
    const decomposed = "Mu\u0308ller GmbH";
    expect(found(`Pay ${decomposed} today`, ["Müller GmbH"]).map(f => f.text)).toEqual([decomposed]);
    expect(found("Pay Müller GmbH today", [decomposed]).map(f => f.text)).toEqual(["Müller GmbH"]);
  });

  it("matches Unicode words and regex characters as written", () => {
    expect(found("Zoë's notes, not Zoëy", ["Zoë"]).map(f => f.text)).toEqual(["Zoë"]);
    expect(found("We use C++ and A.B, not AxB", ["C++", "A.B"]).map(f => f.text)).toEqual(["C++", "A.B"]);
  });

  it("prefers the longer of two overlapping terms and drops duplicates", () => {
    const terms = new Terms(["Falcon", "Falcon Labs", " falcon "]);
    expect(terms.list).toEqual(["Falcon Labs", "Falcon", "falcon"]);
    expect(found("Falcon Labs ships Falcon", ["Falcon", "Falcon Labs"]).map(f => f.text)).toEqual(["Falcon Labs", "Falcon"]);
  });

  it("refuses a term too short to list safely", () => {
    expect(() => new Terms(["a"])).toThrow(/too short/);
    expect(() => new Redactor({ terms: ["ok", " x "] })).toThrow(/too short/);
    expect(new Terms(["", "  "]).list).toEqual([]);
  });

  it("finds no names nobody listed", () => {
    expect(found("Jane Doe met John Smith at Acme Corp in Berlin")).toEqual([]);
  });
});

describe("the redactor", () => {
  const card = printed(CARDS.visa16);
  const request = {
    model: "m",
    system: "You help Acme Corp's finance team.",
    messages: [
      { role: "user", content: `Refund ${card} and pay ${IBANS.GB}. Mail ops@acme-corp.io about Acme Corp.` },
      { role: "user", content: `Again: ${card}` },
    ],
  };
  const redactor = new Redactor({ terms: ["Acme Corp"] });

  it("sends placeholders numbered in prompt order, adds the note, and leaves the input unchanged", () => {
    const before = JSON.stringify(request);
    const prepared = redactor.prepare(request, "/v1/messages");
    expect(JSON.stringify(request)).toBe(before);
    const sent = JSON.stringify(prepared.body);
    for (const value of [card, IBANS.GB, "ops@acme-corp.io", "Acme Corp"]) expect(sent).not.toContain(value);
    expect(prepared.body.system).toBe(`You help [REDACTED_TERM_1]'s finance team.\n\n${REDACTION_NOTE}`);
    expect((prepared.body.messages as { content: string }[])[0]!.content).toBe(
      "Refund [REDACTED_CARD_1] and pay [REDACTED_IBAN_1]. Mail [REDACTED_EMAIL_1] about [REDACTED_TERM_1].",
    );
    expect((prepared.body.messages as { content: string }[])[1]!.content).toBe("Again: [REDACTED_CARD_1]");
    expect(prepared.redacted).toEqual([
      { placeholder: "[REDACTED_TERM_1]", kind: "term", label: "listed term" },
      { placeholder: "[REDACTED_CARD_1]", kind: "card", label: "card number" },
      { placeholder: "[REDACTED_IBAN_1]", kind: "iban", label: "IBAN" },
      { placeholder: "[REDACTED_EMAIL_1]", kind: "email", label: "email address" },
    ]);
  });

  it("puts values back in a parsed answer, tool inputs and JSON arguments included", () => {
    const prepared = redactor.prepare(request, "/v1/messages");
    const answer = {
      content: [
        { type: "text", text: "Refunded [REDACTED_CARD_1] for [REDACTED_TERM_1]." },
        { type: "tool_use", id: "t", name: "pay", input: { iban: "[REDACTED_IBAN_1]", note: "[REDACTED_EMAIL_1]" } },
      ],
      tool_calls: [{ function: { name: "pay", arguments: JSON.stringify({ iban: "[REDACTED_IBAN_1]" }) } }],
    };
    const restored = prepared.answers.restore(answer);
    expect(restored.content[0]!.text).toBe(`Refunded ${card} for Acme Corp.`);
    expect(restored.content[1]!.input).toEqual({ iban: IBANS.GB, note: "ops@acme-corp.io" });
    expect(JSON.parse(restored.tool_calls[0]!.function.arguments)).toEqual({ iban: IBANS.GB });
  });

  it("gives each spelling of a term its own placeholder, so the spelling comes back", () => {
    const prepared = redactor.prepare({ messages: [{ role: "user", content: "acme corp and ACME CORP" }] }, "/chat/completions");
    expect((prepared.body.messages as { content: string }[]).at(-1)!.content).toBe("[REDACTED_TERM_1] and [REDACTED_TERM_2]");
    expect(prepared.answers.restore({ text: "[REDACTED_TERM_2], [REDACTED_TERM_1]" })).toEqual({ text: "ACME CORP, acme corp" });
  });

  it("looks only for the kinds asked for, and does nothing when off", () => {
    const cardsOnly = new Redactor({ kinds: ["card"] }).prepare(request, "/v1/messages");
    expect(cardsOnly.redacted.map(r => r.kind)).toEqual(["card"]);
    const off = new Redactor({ redact: false }).prepare(request, "/v1/messages");
    expect(off.redacted).toEqual([]);
    expect(off.body).toEqual(request);
    expect(() => new Redactor({ kinds: ["name" as never] })).toThrow(/Unknown redaction kind/);
  });

  it("skips placeholder numbers the request already holds", () => {
    const prepared = redactor.prepare({ messages: [{ role: "user", content: `[REDACTED_CARD_1] is a fixture; mine is ${CARDS.amex}` }] }, "/v1/messages");
    expect((prepared.body.messages as { content: string }[])[0]!.content).toBe("[REDACTED_CARD_1] is a fixture; mine is [REDACTED_CARD_2]");
  });

  it("finds values inside the JSON of tool arguments and replaces them in their escaped form", () => {
    const args = JSON.stringify({ to: printed(IBANS.FR), memo: "Acme Corp\ninvoice" });
    const prepared = redactor.prepare({ messages: [{ role: "assistant", tool_calls: [{ id: "c", type: "function", function: { name: "pay", arguments: args } }] }] }, "/chat/completions");
    const sent = (prepared.body.messages as { tool_calls?: { function: { arguments: string } }[] }[]).find(m => m.tool_calls)!;
    expect(JSON.parse(sent.tool_calls![0]!.function.arguments)).toEqual({ to: "[REDACTED_IBAN_1]", memo: "[REDACTED_TERM_1]\ninvoice" });
  });

  it("replaces a value found once wherever it appears again, even inside a longer token", () => {
    const prepared = redactor.prepare({ messages: [{ role: "user", content: `my card ${CARDS.visa16} and again cc${CARDS.visa16}x` }] }, "/v1/messages");
    expect((prepared.body.messages as { content: string }[])[0]!.content).toBe("my card [REDACTED_CARD_1] and again cc[REDACTED_CARD_1]x");
  });

  it("replaces values in every form a JSON encoder writes them in tool arguments", () => {
    const terms = new Redactor({ terms: ["Müller GmbH", "Acme/Labs", "R&D <West>"] });
    const encoded = [
      '{"company":"M\\u00fcller GmbH"}', // Python's json.dumps
      '{"company":"M\\u00FCller GmbH"}',
      '{"team":"Acme\\/Labs"}', // PHP
      '{"team":"R\\u0026D \\u003cWest\\u003e"}', // Go
    ];
    for (const args of encoded) {
      const prepared = terms.prepare({ messages: [{ role: "assistant", tool_calls: [{ id: "c", type: "function", function: { name: "f", arguments: args } }] }] }, "/chat/completions");
      const sent = JSON.stringify(prepared.body);
      expect(prepared.redacted, args).toHaveLength(1);
      expect(JSON.parse(JSON.parse(sent).messages.at(-1).tool_calls[0].function.arguments), args).toEqual(expect.objectContaining({}));
      for (const value of ["Müller", "u00fcller", "u00FCller", "Acme", "R&D", "u0026D"]) expect(sent, args).not.toContain(value);
    }
  });

  it("treats a field named arguments as JSON only when it holds JSON", () => {
    const quoted = new Redactor({ terms: ['Acme "Labs"'] });
    const prepared = quoted.prepare({ messages: [{ role: "assistant", content: [{ type: "tool_use", id: "t", name: "f", input: { arguments: 'see Acme "Labs" here' } }] }] }, "/v1/messages");
    expect(JSON.stringify(prepared.body)).not.toContain("Acme");
    expect(prepared.answers.restore({ input: { arguments: "[REDACTED_TERM_1]" } })).toEqual({ input: { arguments: 'Acme "Labs"' } });
    expect(prepared.answers.restore({ arguments: '{"x":"[REDACTED_TERM_1]"}' })).toEqual({ arguments: '{"x":"Acme \\"Labs\\""}' });
  });

  it("replaces values in object keys, and leaves keys that read as field names", () => {
    const prepared = new Redactor({ terms: ["content"] }).prepare(
      { messages: [{ role: "user", content: [{ type: "tool_result", tool_use_id: "t", content: "the content" }] }], metadata: { "ops@acme-corp.io": "owner" } },
      "/v1/messages",
    );
    const sent = JSON.stringify(prepared.body);
    expect(sent).not.toContain("ops@acme-corp.io");
    expect(sent).toContain('"content":"the [REDACTED_TERM_1]"');
    expect(prepared.body.metadata).toEqual({ "[REDACTED_EMAIL_1]": "owner" });
    expect(prepared.answers.restore({ input: { "[REDACTED_EMAIL_1]": 1 } })).toEqual({ input: { "ops@acme-corp.io": 1 } });
  });

  it("is the same set of kinds the note names", () => {
    for (const name of ["SECRET", "EMAIL", "IP", "CARD", "IBAN", "TERM"]) expect(REDACTION_NOTE).toContain(`[REDACTED_${name}_n]`);
    expect(kinds(`${CARDS.jcb} ${IBANS.NL} 81.200.14.7 jane@gmail.com Falcon`, ["Falcon"])).toEqual(["card", "iban", "ip", "email", "term"]);
  });
});
