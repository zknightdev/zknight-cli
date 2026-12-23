import { ExposureUnavailableError, ZKnightError } from "./errors.js";

/**
 * Privacy routing: the exposure a request accepts. `zero-retention` asks the gateway to use only providers that declare
 * they do not routinely keep prompts or responses, and to refuse the request when the model has none. The gateway
 * decides; this module adds two checks on this machine. The model has to list the level before the prompt is sent, and
 * the answer has to say the level was applied.
 */

/** `standard` is what a request gets when it states nothing. */
export type Exposure = "standard" | "zero-retention";

/** Request header that states the exposure a request accepts. */
export const EXPOSURE_HEADER = "zknight-exposure";
/** Response header that says which level the gateway applied, and what it rests on. */
export const SERVED_EXPOSURE_HEADER = "x-zknight-exposure";

/** The level an answer reports, and its basis: `declared` by the providers, or `local` when nothing was sent to one. */
export type ServedExposure = { level: string; basis: string | null };

/** The level a text names, or null when it names none. Unknown levels are for the caller to refuse, never to ignore. */
export function parseExposure(value: unknown): Exposure | null {
  const level = typeof value === "string" ? value.trim().toLowerCase() : null;
  return level === "standard" || level === "zero-retention" ? level : null;
}

/** An `exposure` option as given, or undefined when it was left out. Throws for anything that is not a level. */
export function exposureOption(value: unknown): Exposure | undefined {
  if (value === undefined) return undefined;
  const level = parseExposure(value);
  if (!level) throw new ZKnightError('exposure must be "standard" or "zero-retention".');
  return level;
}

/** Reads an `X-ZKnight-Exposure` value such as `zero-retention; basis=declared`. */
export function servedExposure(header: string | null | undefined): ServedExposure | null {
  const [level, ...parameters] = (header ?? "").split(";").map(part => part.trim());
  if (!level) return null;
  const basis = parameters.find(parameter => parameter.toLowerCase().startsWith("basis="))?.slice("basis=".length).trim();
  return { level: level.toLowerCase(), basis: basis || null };
}

/** Whether a model from the API lists a level. Null when it lists no levels at all, as on a gateway without them. */
export function offersExposure(model: unknown, exposure: Exposure): boolean | null {
  if (exposure === "standard") return true;
  const levels = model && typeof model === "object" ? (model as { exposure?: unknown }).exposure : undefined;
  if (!Array.isArray(levels)) return null;
  return levels.some(entry => entry && typeof entry === "object" && (entry as { level?: unknown }).level === exposure);
}

/** Throws unless the answer says the level was applied. The prompt has been sent by then, and the error says so. */
export function confirmExposure(exposure: Exposure, header: string | null | undefined): void {
  if (exposure === "standard" || servedExposure(header)?.level === exposure) return;
  throw new ExposureUnavailableError(
    `The answer does not say that ${exposure} was applied, so it was not used. The request had already been sent.`,
    { model: null, sent: true },
  );
}

/** How long a model that offers a level is not looked up again. The gateway checks every request in any case. */
const REMEMBER_MS = 5 * 60_000;

/** Checks that a model offers a level before a request for it is sent. Keep one per client: it remembers the answers. */
export class ExposureCheck {
  private readonly offered = new Map<string, number>();

  /** `lookup` gets one model from `GET /v1/models/{id}`, and throws when there is no such model or no answer. */
  async require(exposure: Exposure, model: unknown, lookup: (model: string) => Promise<unknown>): Promise<void> {
    if (exposure === "standard") return;
    if (typeof model !== "string" || !model) {
      throw new ExposureUnavailableError(`The request names no model, so ${exposure} could not be checked. It was not sent.`, { model: null, sent: false });
    }
    const known = `${exposure} ${model}`;
    if ((this.offered.get(known) ?? 0) > Date.now()) return;
    const offers = offersExposure(await lookup(model), exposure);
    if (offers === null) {
      throw new ExposureUnavailableError(`The API does not say which exposure levels ${model} offers, so ${exposure} could not be checked. The request was not sent.`, { model, sent: false });
    }
    if (!offers) {
      throw new ExposureUnavailableError(`${model} is not available with ${exposure}. The request was not sent. GET /v1/models lists the models that offer it under \`exposure\`.`, { model, sent: false });
    }
    this.offered.set(known, Date.now() + REMEMBER_MS);
  }
}

/** The path of one model, with the slashes in its ID kept. */
export const modelPath = (id: string) => `/models/${id.split("/").map(encodeURIComponent).join("/")}`;
