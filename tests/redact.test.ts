import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { REDACTION_NOTE, describeCounts, findSensitive } from "zknight-sdk/redact";
import { SEED_WORDS } from "../sdk/src/redact/seed-words.js";
import { Scrubber, parseTerms } from "../src/scrub.js";

// Made-up values, assembled here so no file holds anything shaped like a live credential.
const GITHUB = ["gh", "p_", "A1b2C3d4E5f6".repeat(3)].join("");
const OPENAI = ["sk", "-proj-", "Q7w8E9r0T1y2".repeat(3)].join("");
const AWS = ["AK", "IA", "Z7Y6X5W4V3U2T1S0"].join("");
const ZKN = ["zk", "n_", "M3n4B5v6C7x8".repeat(4)].join("");
const ZKS = ["zk", "s_", "Qw-Er_Ty".repeat(5), "uIo"].join("");
const JWT = ["ey", "JhbGciOiJIUzI1NiJ9", ".ey", "JzdWIiOiIxMjM0In0", ".c2lnbmF0dXJlMTIz"].join("");
const ENV_VALUE = "p4ssw0rd-L0ng-Value";
const PEM = ["-----BEGIN ", "PRIVATE KEY-----\n", "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7".repeat(2), "\n-----END ", "PRIVATE KEY-----"].join("");

const mac = Scrubber.forMachine({ home: "/Users/alice", host: "alices-mbp", platform: "darwin" });
const enc = (value: unknown) => new TextEncoder().encode(typeof value === "string" ? value : JSON.stringify(value));
const dec = (bytes: Uint8Array) => new TextDecoder().decode(bytes);
const found = (text: string) => findSensitive(text).map(f => ({ label: f.label, text: text.slice(f.start, f.end) }));

function pieces(text: string, size: number): ReadableStream<Uint8Array> {
  const bytes = enc(text);
  return new ReadableStream({
    start(controller) {
      for (let at = 0; at < bytes.length; at += size) controller.enqueue(bytes.slice(at, at + size));
      controller.close();
    },
  });
}
const deltas = (sse: string, type: string, field: string) =>
  sse.split("\n").filter(line => line.startsWith("data: ") && line.includes(type)).map(line => JSON.parse(line.slice(6)).delta[field]).join("");
const block = (type: string, field: string, parts: string[]) =>
  [...parts.map(part => `event: content_block_delta\ndata: ${JSON.stringify({ type: "content_block_delta", index: 0, delta: { type, [field]: part } })}`),
    'event: content_block_stop\ndata: {"type":"content_block_stop","index":0}', ""].join("\n\n");

describe("finding secrets", () => {
  it("finds keys with a provider prefix, JWTs and private key blocks", () => {
    const text = `token ${GITHUB}, key ${OPENAI}, aws ${AWS}, zk ${ZKN}, cli ${ZKS}, jwt ${JWT}\n${PEM}`;
    expect(found(text).map(f => f.label)).toEqual(["GitHub token", "API key", "AWS access key", "ZKnight API key", "ZKnight CLI session", "JWT", "private key"]);
    expect(found(text)[0]!.text).toBe(GITHUB);
    expect(found(text).at(-1)!.text).toBe(PEM);
  });

  it("finds the value of a secret assignment in .env lines, code, JSON and Read output, and only the value", () => {
    expect(found(`API_KEY=${ENV_VALUE}\nDEBUG=true`)).toEqual([{ label: "secret assignment", text: ENV_VALUE }]);
    expect(found(`     1→export DB_PASSWORD="${ENV_VALUE}"`)[0]!.text).toBe(ENV_VALUE);
    expect(found(`const clientSecret = '${ENV_VALUE}';`)[0]!.text).toBe(ENV_VALUE);
    expect(found(`{"api_key": "${ENV_VALUE}"}`)[0]!.text).toBe(ENV_VALUE);
    expect(found(`POSTGRES_PASSWORD: ${ENV_VALUE}`)[0]!.text).toBe(ENV_VALUE);
    expect(found(`curl -H "Authorization: Bearer ${ENV_VALUE}"`)).toEqual([{ label: "Authorization header", text: ENV_VALUE }]);
    expect(found(`postgres://app:${ENV_VALUE}@db.internal:5432/app`)).toEqual([{ label: "password in a URL", text: ENV_VALUE }]);
  });

  it("finds an unquoted secret in the middle of a line, and only the value", () => {
    const value = "Zq8vK2mR7xT4wN9bLc3Hj6Yd1Fs5Gp0Q";
    const texts = (text: string) => found(text).filter(f => f.label === "secret assignment").map(f => f.text);
    for (const line of [
      `user=bob password=${value} ip=10.0.0.1`,
      `2026-12-24 02:13:07 login password: ${value} from 10.0.0.1`,
      `API_KEY=${value} DEBUG=true node server.js`,
      `password=${value}\tip=10.0.0.1`,
      `user=bob, password=${value}, ip=10.0.0.1`,
      `Server=db;Password=${value};Database=app`,
      `GET /cb?state=1&access_token=${value}&page=2 200`,
      `password = ${value} ; next`,
      `{user: bob, password: ${value}, ip: 10.0.0.1}`,
      `The password: ${value}. Change it.`,
    ]) expect(texts(line), line).toEqual([value]);
    // Passwords people make up, where the line reads as a log or a query string rather than as code.
    for (const typed of ["Summer2026!", "sunshine7", "p4ssw0rd-L0ng", "ab=cd1234", "correct-horse-9"]) {
      expect(texts(`user=bob password=${typed} ip=10.0.0.1`), typed).toEqual([typed]);
    }
    expect(texts(`password=${value} token=${ENV_VALUE} ok`)).toEqual([value, ENV_VALUE]);
  });

  it("finds a secret assignment inside the value of another one", () => {
    const value = "Zq8vK2mR7xT4wN9bLc3Hj6Yd1Fs5Gp0Q";
    for (const line of [
      `https://app.acme.io/cb?access_token=${value}`,
      `https://app.acme.io/cb?access_token=${value}&state=1`,
      `url=https://app.acme.io/cb?access_token=${value} status=200`,
      `msg:password=${value} ip=10.0.0.1`,
      `token: https://app.acme.io/cb?access_token=${value} ok`,
    ]) expect(found(line), line).toEqual([{ label: "secret assignment", text: value }]);
    // The password of a URL is found alone, without the host after it.
    expect(found(`git clone https://token:${value}@git.acme.io/app.git app`)).toEqual([{ label: "password in a URL", text: value }]);
  });

  it("finds an unquoted secret right before a closing quote or bracket, and one given to a command", () => {
    const value = "Zq8vK2mR7xT4wN9bLc3Hj6Yd1Fs5Gp0Q";
    for (const line of [
      `{"level":"info","msg":"login user=bob password=${value}"}`,
      `curl "https://app.acme.io/v1?api_key=${value}"`,
      `curl -H 'X-Api-Key: ${value}' https://app.acme.io`,
      `(password=${value})`,
      `{user: bob, password: ${value}}`,
      `[token=${value}]`,
      `<https://app.acme.io/cb?token=${value}>`,
      `user=bob|password=${value}|ip=10.0.0.1`,
      `"DB_PASSWORD=${value}\\nDEBUG=true"`,
      `-DB_PASSWORD=${value}`,
      `mysql --password=${value} app`,
      `deploy --api-key ${value} --force`,
      `deploy --token "${value}" --force`,
      `deploy --token='${value}'`,
      `API key: ${value} for the shop`,
      `"secret key": "${value}"`,
    ]) expect(found(line), line).toEqual([{ label: "secret assignment", text: value }]);
    const wallet = `0x${"a1b2c3d4".repeat(8)}`;
    expect(found(`my private key: ${wallet}, please check`)).toEqual([{ label: "secret assignment", text: wallet }]);
  });

  it("leaves code, prose and ordinary log fields alone in the middle of a line", () => {
    for (const line of [
      "the password: something you remember",
      "a password: 8-character minimum, with one digit",
      "the secret: base64-encoded, never logged",
      "an API key: 32-byte random value",
      "token = getToken(x)",
      "token = getToken2(x); next()",
      "const token = tokenBase64;",
      "const secret = sha256Digest; // hashed",
      "connect(user=name, password=password2, token=token_v2, port=1)",
      "function sign(privateKey: Uint8Array, token: Base64Url) {}",
      "interface Keys { secretKey: Uint8Array; token: string }",
      "if (token==expected_v2 && password===stored_v2 ) return;",
      "const { token: oauth2Token, secret: hs256Secret } = config;",
      "GET https://app.acme.io/list?page=2&token_type=bearer&sort=asc 200",
      "https://app.acme.io/reset?token=your-token-1234&next=/home",
      "user=bob status=200 bytes=51234 trace=4bf92f3577b34da6 path=/v1/chat",
      "token_expires=2026-12-24T02:13:07Z user=bob",
      "password_changed_at: 2026-12-24T02:13:07.123+07:00, by: admin",
      "token_ttl=3600seconds user=bob max_tokens=4096 tokens=1200abcd ok",
      "GOOGLE_APPLICATION_CREDENTIALS=/home/deploy/keys/app1.json node server.js",
      "{ tokenReserve: 645_346_924_358n, tokenSupply: 700000000n * 10n }",
      "PWD=/Users/alice/app2 token=$TOKEN2 password=<password2> secret=[REDACTED_SECRET_1] ok",
      "password=xxxxxxxx1234 user=bob",
      "connect(name, password=password2)",
      "sign({ token: tokenV2 })",
      "f(token: Base58EncodedString)",
      "'token=' + token2 + 'x'",
      "deploy --token-type bearer12 --max-tokens 4096abcd --token $TOKEN2",
      "deploy --password --force2now",
      "the private key: secp256k1 scalar, the public key: 04a1b2c3d4e5 point",
      "key: 550e8400a1b2 user=bob",
    ]) expect(found(line), line).toEqual([]);
  });

  it("takes time in step with the length of a line", () => {
    const size = 1_000_000;
    const fill = (piece: string, tail = "") => piece.repeat(Math.ceil(size / piece.length)) + tail;
    for (const line of [
      fill("password=Zq8vK2mR7xT4 ip=10.0.0.1 "),
      fill("a=", "("),
      fill("token=", "("),
      fill("token=", " x"),
      fill(`${"token=".repeat(340)}(`),
      `password=${fill("a1")}(`,
      `password${fill(" ")}x`,
      fill("token=Zq8vK2mR7x # "),
      fill("token-"),
      fill("--token "),
      fill("legal winner thank "),
      fill("seed phrase: legal winner "),
      fill("mnemonic is "),
      fill("private key "),
      fill(`private key 0x${"4c0883a6".repeat(8)} `),
      fill(`0x${"4c0883a6".repeat(8)} is my private key `),
      fill(`0x${"4c0883a6".repeat(8)} `),
      fill("4c0883a6"),
      fill("5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ "),
    ]) {
      const start = performance.now();
      findSensitive(line);
      expect(performance.now() - start, line.slice(0, 20)).toBeLessThan(1500);
    }
  });

  it("finds email addresses and public IP addresses", () => {
    expect(found("mail jane.doe+dev@gmail.com or 370266456+jane@users.noreply.github.com")).toEqual([
      { label: "email address", text: "jane.doe+dev@gmail.com" },
      { label: "email address", text: "370266456+jane@users.noreply.github.com" },
    ]);
    expect(found("ssh root@81.200.14.7 -p 22")).toEqual([{ label: "IP address", text: "81.200.14.7" }]);
    expect(found("curl http://81.200.14.7/health")[0]!.text).toBe("81.200.14.7");
  });

  it("leaves placeholders, references, counts, examples and private addresses alone", () => {
    const text = [
      "OPENAI_API_KEY=sk-proj-xxxxxxxxxxxxxxxxxxxxxxxx",
      "API_KEY=your-api-key-here",
      'password: "changeme"',
      "const apiKey = process.env.API_KEY;",
      "token = jwt.encode(payload, key)",
      "max_tokens: 4096",
      'tokenizer = "cl100k_base"',
      "GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}",
      "git clone git@github.com:org/repo.git",
      "icon@2x.png and user@example.com and a@b.test",
      "Mozilla/5.0 Chrome/120.0.0.0 Safari/537.36 v1.2.3.4",
      "http://192.168.1.10:3000 10.0.0.2 127.0.0.1 8.8.8.8 203.0.113.9",
      "Authorization: Bearer $ZKNIGHT_PROXY_SECRET",
      "PWD=/Users/alice/app2",
      "postgres://postgres:postgres@localhost:5432/db",
      "[REDACTED_SECRET_1] and -----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----",
    ].join("\n");
    expect(found(text)).toEqual([]);
  });
});

describe("wallet recovery phrases", () => {
  // Published BIP-39 test vectors.
  const TWELVE = "legal winner thank year wave sausage worth useful legal winner thank yellow";
  const TWENTY_FOUR = "void come effort suffer camp survey warrior heavy shoot primary clutch crush open amazing screen patrol group space point ten exist slush involve unfold";
  const phrases = (text: string) => found(text).filter(f => f.label === "recovery phrase").map(f => f.text);

  it("uses the standard English word list", () => {
    expect(SEED_WORDS.size).toBe(2048);
    expect(createHash("sha256").update(`${[...SEED_WORDS].join("\n")}\n`).digest("hex")).toBe("2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda");
  });

  it("finds a phrase in a sentence, a file, a list and capitals", () => {
    expect(phrases(`My seed phrase is ${TWELVE}. Is it safe?`)).toEqual([TWELVE]);
    expect(phrases(`I lost access. ${TWENTY_FOUR}`)).toEqual([TWENTY_FOUR]);
    expect(phrases(`MNEMONIC="${TWELVE}"`)).toEqual([TWELVE]);
    expect(phrases(`seed: ${TWELVE.toUpperCase()}`)).toEqual([TWELVE.toUpperCase()]);
    const words = TWELVE.split(" ");
    const lines = words.map((word, at) => `${at + 1}. ${word}`).join("\n");
    expect(phrases(`Recovery phrase:\n${lines}\nDone.`)).toEqual([lines.slice(3)]);
    expect(phrases(words.join(", "))).toEqual([words.join(", ")]);
    expect(phrases(words.join("\n"))).toEqual([words.join("\n")]);
    expect(phrases(`const words = ${JSON.stringify(words)};`)).toEqual([JSON.stringify(words).slice(2, -2)]);
    // The phrases every wallet's tests use are hidden too: they come back in the answer.
    expect(phrases(`${"abandon ".repeat(11)}about`)).toEqual([`${"abandon ".repeat(11)}about`]);
  });

  it("finds a phrase with misspelled or unknown words when the text says what it is", () => {
    const misspelled = TWELVE.replace("sausage", "sausge").replace("useful", "usefull");
    expect(phrases(`Seed phrase: ${misspelled}`)).toEqual([misspelled]);
    expect(phrases(`my recovery phrase is "${misspelled}", what now?`)).toEqual([misspelled]);
    expect(phrases(`mnemonic: ${misspelled}\nplease help me get into my account again today, thanks`)).toEqual([misspelled]);
    expect(phrases(misspelled)).toEqual([]);
    const twoLines = `${TWENTY_FOUR.replace("come", "comme").replace("open amazing", "open\namazing")}`;
    expect(phrases(`Seed phrase: ${twoLines}`)).toEqual([twoLines]);
  });

  it("leaves prose, word lists and short runs alone", () => {
    for (const text of [
      TWELVE.split(" ").slice(0, 11).join(" "),
      "Seed phrase: never share it with anyone, and do not type it into a website that asks you for it, because they can take it all.",
      "A recovery phrase is a list of twelve words that a wallet makes for you when you first open it, so write it down.",
      "Mnemonic: the words are drawn from a fixed list of 2048 words and the last one holds a checksum of the others in it.",
      [...SEED_WORDS].slice(100, 160).join("\n"),
      JSON.stringify([...SEED_WORDS].slice(100, 124)),
      "test ".repeat(30),
      `A very ${"long ".repeat(12)}line`,
      'const kinds = ["type", "name", "code", "image", "item", "key", "label", "like", "link", "list", "original", "raw", "color"];',
    ]) expect(phrases(text), text.slice(0, 60)).toEqual([]);
  });

  it("sends a placeholder for the phrase", () => {
    const sent = dec(mac.prepare(enc({ model: "m", messages: [{ role: "user", content: `Seed phrase: ${TWELVE}` }] })).body);
    expect(sent).not.toContain("sausage");
    expect(JSON.parse(sent).messages.at(-1).content).toBe("Seed phrase: [REDACTED_SECRET_1]");
  });
});

describe("wallet keys", () => {
  // Published sample keys: the web3.js docs, the Bitcoin wiki, BIP-32 test vector 1 and the first Hardhat accounts. The
  // long base58 value is made up.
  const HEX = "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318";
  const ACCOUNTS = ["0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80", "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"];
  const WIF = "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ";
  const WIF_SHORT = "KwdMAjGmerYanjeui5SHS7JkmpZvVipYvB2LJGU1ZxJwYvP98617";
  const XPRV = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
  const BASE58_64 = "2AbCdEfGhJkMnPqRsTuVwXyZ3aBcDeFgHiJ4kLmNoPqRsTuVwXyZ5AbCdEfGhJkMnPqRsTuVwXyZ6aBcDeFg";
  const keys = (text: string) => found(text).filter(f => f.label === "private key").map(f => f.text);

  it("finds a key in a sentence that says what it is", () => {
    const wallet = `0x${HEX}`;
    for (const text of [
      `my wallet private key is ${wallet} can you check it`,
      `here is my wallet key ${wallet}, what is the address?`,
      `My private key ${wallet}`,
      `The private key for this address is ${wallet}.`,
      `private key for my wallet ${wallet}`,
      `Private key of 0x2c7536E3605D9C16a7a3D7b1898e529396a65c23 is ${wallet}`,
      `import this privkey: ${wallet} into MetaMask`,
      `I lost access. This is my private key:\n${wallet}\nPlease help`,
      `This is my private key.\n\n\`${wallet}\``,
      `| Private key | ${wallet} |`,
      `the key to my wallet is "${wallet}"`,
      `my key is ${wallet}`,
      `cast wallet import with private-key ${wallet} now`,
      `wallet secret ${wallet}`,
      `${wallet} is my private key`,
      `${wallet} (private key)`,
      `${wallet} <- metamask private key`,
      `Is ${wallet} a safe private key?`,
      `Is this private key valid? ${wallet}`,
    ]) expect(keys(text), text).toEqual([wallet]);
    expect(keys(`my private key is ${HEX} please import it`)).toEqual([HEX]);
    expect(keys(`MY PRIVATE KEY IS ${HEX.toUpperCase()}`)).toEqual([HEX.toUpperCase()]);
    expect(keys(`my solana private key is ${BASE58_64}`)).toEqual([BASE58_64]);
    expect(keys(`Keypair.fromSecretKey(bs58.decode("${BASE58_64}"))`)).toEqual([BASE58_64]);
  });

  it("finds a key in code, commands and tables", () => {
    const wallet = `0x${HEX}`;
    const address = "0x2c7536E3605D9C16a7a3D7b1898e529396a65c23";
    for (const text of [
      `const wallet = new ethers.Wallet("${wallet}", provider);`,
      `const account = privateKeyToAccount('${wallet}')`,
      `acct = Account.from_key("${wallet}")`,
      `vm.startBroadcast(${wallet});`,
      `const deployerPrivateKey =\n  "${wallet}";`,
      `robinhood: { url: RPC_URL, accounts: ["${wallet}"] }`,
      `cast wallet address ${wallet}`,
      `export PK=${wallet}`,
      `Address:     ${address}\nPrivate key for it: ${wallet}`,
      `address,private_key\n${address},${wallet}`,
      `| Address | Private Key |\n|---|---|\n| ${address} | ${wallet} |`,
    ]) expect(keys(text), text).toEqual([wallet]);
  });

  it("finds every key of a list", () => {
    expect(keys(`Private Keys\n==================\n\n(0) ${ACCOUNTS[0]}\n(1) ${ACCOUNTS[1]}\n`)).toEqual(ACCOUNTS);
    expect(keys(`my private keys are ${ACCOUNTS[0]} and ${ACCOUNTS[1]}.`)).toEqual(ACCOUNTS);
    expect(keys(`private keys: ["${ACCOUNTS[0]}", "${ACCOUNTS[1]}"]`)).toEqual(ACCOUNTS);
  });

  it("finds keys in wallet export formats without a word about them", () => {
    for (const key of [WIF, WIF_SHORT, XPRV]) expect(keys(`use ${key} to sign`), key).toEqual([key]);
    expect(keys(`${WIF.slice(0, -1)}`)).toEqual([]);
    expect(keys(XPRV.replace("xprv", "xpub"))).toEqual([]);
  });

  it("leaves hashes, addresses and public keys alone", () => {
    const hash = `0x${HEX}`;
    for (const text of [
      `look at transaction ${hash}`,
      `sha256 ${HEX}  app.tar.gz`,
      `use ${hash} as the salt`,
      `I signed transaction ${hash} with my private key`,
      `my private key signed tx ${hash}`,
      `the private key signs the message hash ${hash}`,
      `private key hash is ${hash}`,
      `The private key stays secret, its public key is ${hash}`,
      `the private key for ${hash} is in the vault`,
      `the private key of address ${hash} is lost`,
      `Never share your private key. The block is ${hash}`,
      `Never share your private key. See ${hash}`,
      `sent with my private key, see https://robin.etherscan.io/tx/${hash}`,
      `// the private key\nbytes32 constant ROOT = ${hash};`,
      `vm.sign(privateKey, ${hash})`,
      `const pk=t(3);const x=BigInt("${hash}")`,
      `${hash} is the hash of my private key`,
      `${hash} was signed by my private key`,
      `${hash} is not a private key`,
      `my private key is 0x${"0".repeat(64)}`,
      `my private key is safe. ${hash}`,
      `encrypted with my private key, output ${hash}`,
      `-----BEGIN DATA-----\nprivate key/${HEX}/`,
      `the private key for 0x2c7536E3605D9C16a7a3D7b1898e529396a65c23 is in the vault`,
    ]) expect(keys(text), text).toEqual([]);
    // Only the key of a sentence that also holds a hash.
    expect(keys(`my private key is ${ACCOUNTS[0]} and the tx hash is ${hash}`)).toEqual([ACCOUNTS[0]]);
    expect(keys(`tx ${hash} used private key ${ACCOUNTS[0]}`)).toEqual([ACCOUNTS[0]]);
  });

  it("hides two secrets that run into each other as one", () => {
    const text = `my private key is ${HEX}legal winner thank year wave sausage worth useful legal winner thank yellow`;
    expect(found(text).map(f => f.text)).toEqual([text.slice("my private key is ".length)]);
  });

  it("sends a placeholder and puts the key back", () => {
    const prepared = mac.prepare(enc({ model: "m", messages: [{ role: "user", content: `my private key is 0x${HEX}, what is its address?` }] }));
    expect(JSON.parse(dec(prepared.body)).messages.at(-1).content).toBe("my private key is [REDACTED_SECRET_1], what is its address?");
    expect(prepared.redacted.map(r => `${r.placeholder} ${r.label}`)).toEqual(["[REDACTED_SECRET_1] private key"]);
  });
});

describe("redacting requests", () => {
  const request = {
    model: "m",
    messages: [
      { role: "user", content: `Why does /Users/alice/app fail? My key is ${OPENAI}, mail me at jane@gmail.com` },
      { role: "assistant", content: [{ type: "tool_use", id: "t1", name: "Read", input: { file_path: "/Users/alice/app/.env" } }] },
      { role: "user", content: [{ type: "tool_result", tool_use_id: "t1", content: `     1→OPENAI_API_KEY=${OPENAI}\n     2→DB_PASSWORD=${ENV_VALUE}\n     3→SERVER=81.200.14.7` }] },
      { role: "user", content: `I also typed ${ENV_VALUE} by hand.` },
    ],
    system: "Commits are signed by ops@acme-corp.io.",
  };

  it("sends placeholders, never the values, numbered from the system prompt on", () => {
    const prepared = mac.prepare(enc(request));
    const sent = dec(prepared.body);
    for (const value of [OPENAI, ENV_VALUE, "jane@gmail.com", "ops@acme-corp.io", "81.200.14.7", "/Users/alice"]) expect(sent).not.toContain(value);
    const body = JSON.parse(sent);
    expect(body.system).toBe(`Commits are signed by [REDACTED_EMAIL_1].\n\n${REDACTION_NOTE}`);
    expect(body.messages[0].content).toBe("Why does /Users/user/app fail? My key is [REDACTED_SECRET_1], mail me at [REDACTED_EMAIL_2]");
    expect(body.messages[2].content[0].content).toBe("     1→OPENAI_API_KEY=[REDACTED_SECRET_1]\n     2→DB_PASSWORD=[REDACTED_SECRET_2]\n     3→SERVER=[REDACTED_IP_1]");
    // A value found once is replaced wherever else it appears, even where no pattern would find it.
    expect(body.messages[3].content).toBe("I also typed [REDACTED_SECRET_2] by hand.");
    expect(prepared.redacted.map(r => `${r.placeholder} ${r.label}`)).toEqual([
      "[REDACTED_EMAIL_1] email address",
      "[REDACTED_SECRET_1] API key",
      "[REDACTED_EMAIL_2] email address",
      "[REDACTED_SECRET_2] secret assignment",
      "[REDACTED_IP_1] IP address",
    ]);
  });

  it("gives the same request the same bytes, and keeps the numbers as the conversation grows", () => {
    const first = dec(mac.prepare(enc(request)).body);
    expect(dec(mac.prepare(enc(request)).body)).toBe(first);
    const longer = { ...request, messages: [...request.messages, { role: "user", content: `New key ${GITHUB}` }] };
    const grown = JSON.parse(dec(mac.prepare(enc(longer)).body));
    expect(JSON.stringify(grown.messages.slice(0, -1))).toBe(JSON.stringify(JSON.parse(first).messages));
    expect(grown.messages.at(-1).content).toBe("New key [REDACTED_SECRET_3]");
  });

  it("skips numbers the request already holds as text and does not fill them in", () => {
    const prepared = mac.prepare(enc({ messages: [{ role: "user", content: `The test expects [REDACTED_SECRET_1]; my key is ${GITHUB}` }] }), "/v1/messages");
    expect(JSON.parse(dec(prepared.body)).messages[0].content).toBe("The test expects [REDACTED_SECRET_1]; my key is [REDACTED_SECRET_2]");
    expect(prepared.answers.answer(JSON.stringify({ text: "[REDACTED_SECRET_1] or [REDACTED_SECRET_2]" }))).toBe(JSON.stringify({ text: `[REDACTED_SECRET_1] or ${GITHUB}` }));
  });

  it("finds secrets inside OpenAI tool arguments and keeps signatures as they are", () => {
    const body = {
      messages: [
        { role: "assistant", tool_calls: [{ id: "c", type: "function", function: { name: "write", arguments: JSON.stringify({ path: ".env", content: `API_KEY=${ENV_VALUE}\n` }) } }] },
        { role: "assistant", content: [{ type: "thinking", thinking: `uses ${GITHUB}`, signature: `sig-${GITHUB}` }] },
      ],
    };
    const sent = JSON.parse(dec(mac.prepare(enc(body), "/v1/chat/completions").body));
    expect(sent.messages[0]).toEqual({ role: "system", content: REDACTION_NOTE });
    expect(JSON.parse(sent.messages[1].tool_calls[0].function.arguments).content).toBe("API_KEY=[REDACTED_SECRET_1]\n");
    expect(sent.messages[2].content[0].thinking).toBe("uses [REDACTED_SECRET_2]");
    expect(sent.messages[2].content[0].signature).toBe(`sig-${GITHUB}`);
  });

  it("adds the note on placeholders where each API keeps its system prompt, and only when something was redacted", () => {
    const secret = `key ${GITHUB}`;
    const cached = [{ type: "text", text: "You are a coding agent.", cache_control: { type: "ephemeral" } }];
    const messages = JSON.parse(dec(mac.prepare(enc({ system: cached, messages: [{ role: "user", content: secret }] }), "/v1/messages").body));
    expect(messages.system).toEqual([...cached, { type: "text", text: REDACTION_NOTE }]);
    const chat = JSON.parse(dec(mac.prepare(enc({ messages: [{ role: "system", content: "Be brief." }, { role: "user", content: secret }] }), "/v1/chat/completions").body));
    expect(chat.messages[0]).toEqual({ role: "system", content: `Be brief.\n\n${REDACTION_NOTE}` });
    expect(chat.messages).toHaveLength(2);
    const responses = JSON.parse(dec(mac.prepare(enc({ input: [{ role: "user", content: secret }] })).body));
    expect(responses.instructions).toBe(REDACTION_NOTE);
    const clean = enc({ system: "Be brief.", messages: [{ role: "user", content: "hi" }] });
    expect(mac.prepare(clean, "/v1/messages").body).toBe(clean);
  });

  it("sends secrets as written with redaction off", () => {
    const plain = Scrubber.forMachine({ home: "/Users/alice", host: "alices-mbp", platform: "darwin" }, { redact: false });
    const prepared = plain.prepare(enc(request));
    expect(prepared.redacted).toEqual([]);
    expect(dec(prepared.body)).toContain(OPENAI);
    expect(dec(prepared.body)).not.toContain("/Users/alice");
  });
});

describe("putting values back", () => {
  it("restores values in a streamed tool call cut at every point, the private key in its JSON form", async () => {
    const prepared = mac.prepare(enc({ messages: [{ role: "user", content: `Save this key:\n${PEM}\nand ${GITHUB}` }] }));
    expect(dec(prepared.body)).not.toContain("MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7");
    const json = '{"path": "/Users/user/k.pem", "content": "[REDACTED_SECRET_1]", "token": "[REDACTED_SECRET_2]"}';
    const expected = `{"path": "/Users/alice/k.pem", "content": ${JSON.stringify(PEM)}, "token": "${GITHUB}"}`;
    for (let cut = 0; cut <= json.length; cut++) {
      const sse = block("input_json_delta", "partial_json", [json.slice(0, cut), json.slice(cut)]);
      const out = await new Response(prepared.answers.stream(pieces(sse, 9))).text();
      expect(deltas(out, "input_json_delta", "partial_json")).toBe(expected);
    }
  });

  it("restores placeholders in streamed text that arrives in small pieces", async () => {
    const prepared = mac.prepare(enc({ messages: [{ role: "user", content: "ip 81.200.14.7, mail jane@gmail.com" }] }));
    const full = "Connect to [REDACTED_IP_1] and write to [REDACTED_EMAIL_1].";
    const parts: string[] = [];
    for (let at = 0; at < full.length; at += 3) parts.push(full.slice(at, at + 3));
    const out = await new Response(prepared.answers.stream(pieces(block("text_delta", "text", parts), 5))).text();
    expect(deltas(out, "text_delta", "text")).toBe("Connect to 81.200.14.7 and write to jane@gmail.com.");
  });
});

describe("account numbers and listed terms in the proxy", () => {
  // Made up; the check digit was computed with a separate Luhn implementation.
  const CARD = "5382 1993 5181 9096";
  const IBAN = "NL91 ABNA 0417 1643 00";

  it("reads a terms file: one word or phrase per line, comments and blank lines skipped", () => {
    expect(parseTerms("# clients\nAcme Corp\n\n  Falcon  \r\n#Not this\n")).toEqual(["Acme Corp", "Falcon"]);
  });

  it("redacts card numbers, IBANs and listed terms with the machine's details, and puts them back", async () => {
    const scrub = Scrubber.forMachine({ home: "/Users/alice", host: "alices-mbp", platform: "darwin" }, { terms: ["Acme Corp"] });
    expect(scrub.terms).toEqual(["Acme Corp"]);
    const prepared = scrub.prepare(enc({ messages: [{ role: "user", content: `Pay ${IBAN} with ${CARD} for Acme Corp, see /Users/alice/inv.pdf` }] }), "/v1/messages");
    const sent = JSON.parse(dec(prepared.body));
    expect(sent.messages[0].content).toBe("Pay [REDACTED_IBAN_1] with [REDACTED_CARD_1] for [REDACTED_TERM_1], see /Users/user/inv.pdf");
    expect(describeCounts(prepared.redacted)).toBe("1 card number, 1 IBAN, 1 listed term");
    const out = await new Response(prepared.answers.stream(pieces(block("text_delta", "text", ["Paid [REDACTED_IB", "AN_1] for [REDACTED_TERM_1] (/Users/user)"]), 4))).text();
    expect(deltas(out, "text_delta", "text")).toBe(`Paid ${IBAN} for Acme Corp (/Users/alice)`);
  });

  it("reports nothing for identifiers it removes before sending", () => {
    const scrub = Scrubber.forMachine({ home: "/Users/alice", host: "alices-mbp", platform: "darwin" });
    const prepared = scrub.prepare(enc({ user: "bob@gmail.com", metadata: { user_id: CARD }, messages: [{ role: "user", content: "hi" }] }), "/v1/messages");
    expect(prepared.redacted).toEqual([]);
    expect(JSON.parse(dec(prepared.body))).toEqual({ messages: [{ role: "user", content: "hi" }] });
  });

  it("turns all of it off with redaction off", () => {
    const plain = Scrubber.forMachine({ home: "/Users/alice", host: "alices-mbp", platform: "darwin" }, { redact: false });
    expect(dec(plain.prepare(enc({ messages: [{ role: "user", content: CARD }] })).body)).toContain(CARD);
  });
});
