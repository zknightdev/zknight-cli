/**
 * Request and response types of ZKnight API v1. Every request type accepts more fields than it lists: the gateway
 * passes on what it supports and answers `unsupported_parameter` for the rest, so new fields work before this
 * package names them. See docs.zknight.run/api-reference for every field.
 */

type Extra = { [field: string]: unknown };

// Models

export type ModelCapability = "tools" | "vision" | "reasoning" | "structured_output" | "pdf_input" | "audio_input" | "video_input" | "parallel_tool_calls";

/** Listed prices in US dollars per million tokens. A price the model does not have is left out. */
export type ModelPricing = {
  currency: "USD";
  unit: "per_million_tokens";
  input?: number;
  output?: number;
  cache_read?: number;
  cache_write?: number;
};

export type Model = {
  /** The ID to pass as `model`, in the form `provider/model`. */
  id: string;
  object: "model";
  created: number;
  owned_by: string;
  name?: string;
  type?: "chat" | "embedding";
  context_length?: number;
  max_output_tokens?: number;
  pricing?: ModelPricing;
  capabilities?: ModelCapability[];
  reasoning_efforts?: string[];
  /** Exposure levels the model offers besides `standard`, such as `{ level: "zero-retention", basis: "declared" }`. */
  exposure?: { level: string; basis: string }[];
};

export type ModelList = { object: "list"; data: Model[] };

// Chat Completions (OpenAI format)

export type ChatContentPart =
  | { type: "text"; text: string }
  | { type: "image_url"; image_url: { url: string; detail?: "auto" | "low" | "high" } }
  | ({ type: string } & Extra);

export type ToolCall = { id: string; type: "function"; function: { name: string; arguments: string } };

export type ChatMessage =
  | ({ role: "system" | "developer"; content: string | ChatContentPart[]; name?: string } & Extra)
  | ({ role: "user"; content: string | ChatContentPart[]; name?: string } & Extra)
  | ({ role: "assistant"; content?: string | ChatContentPart[] | null; tool_calls?: ToolCall[]; reasoning?: string } & Extra)
  | ({ role: "tool"; content: string | ChatContentPart[]; tool_call_id: string } & Extra);

export type ChatTool = { type: "function"; function: { name: string; description?: string; parameters?: Record<string, unknown>; strict?: boolean } };

export type ChatCompletionCreateParams = {
  model: string;
  messages: ChatMessage[];
  max_tokens?: number;
  max_completion_tokens?: number;
  stream?: boolean;
  stream_options?: { include_usage?: boolean };
  tools?: ChatTool[];
  tool_choice?: "auto" | "none" | "required" | { type: "function"; function: { name: string } };
  response_format?: { type: "text" | "json_object" } | { type: "json_schema"; json_schema: { name: string; schema?: Record<string, unknown>; strict?: boolean } };
  reasoning_effort?: string;
  stop?: string | string[];
  temperature?: number;
  top_p?: number;
} & Extra;

export type ChatCompletionCreateParamsStreaming = ChatCompletionCreateParams & { stream: true };
export type ChatCompletionCreateParamsNonStreaming = ChatCompletionCreateParams & { stream?: false | null };

export type CompletionUsage = { prompt_tokens: number; completion_tokens: number; total_tokens: number } & Extra;

export type ChatCompletion = {
  id: string;
  object: "chat.completion";
  created: number;
  model: string;
  choices: {
    index: number;
    message: { role: "assistant"; content: string | null; reasoning?: string; tool_calls?: ToolCall[] } & Extra;
    finish_reason: "stop" | "length" | "tool_calls" | "content_filter";
  }[];
  usage: CompletionUsage;
} & Extra;

export type ChatCompletionChunk = {
  id: string;
  object: "chat.completion.chunk";
  created: number;
  model: string;
  choices: {
    index: number;
    delta: {
      role?: "assistant";
      content?: string | null;
      reasoning?: string;
      tool_calls?: { index: number; id?: string; type?: "function"; function?: { name?: string; arguments?: string } }[];
    } & Extra;
    finish_reason: "stop" | "length" | "tool_calls" | "content_filter" | null;
  }[];
  usage?: CompletionUsage | null;
} & Extra;

// Messages (Anthropic format)

export type MessageParam = { role: "user" | "assistant"; content: string | ({ type: string } & Extra)[] } & Extra;

export type MessageTool = { name: string; description?: string; input_schema: Record<string, unknown> } & Extra;

export type MessageCreateParams = {
  model: string;
  max_tokens: number;
  messages: MessageParam[];
  system?: string | ({ type: string } & Extra)[];
  stream?: boolean;
  tools?: MessageTool[];
  tool_choice?: { type: "auto" | "any" | "none" } | { type: "tool"; name: string } | Extra;
  thinking?: Extra;
  stop_sequences?: string[];
  temperature?: number;
  top_p?: number;
  top_k?: number;
} & Extra;

export type MessageCreateParamsStreaming = MessageCreateParams & { stream: true };
export type MessageCreateParamsNonStreaming = MessageCreateParams & { stream?: false | null };

export type ContentBlock =
  | ({ type: "text"; text: string } & Extra)
  | ({ type: "tool_use"; id: string; name: string; input: unknown } & Extra)
  | ({ type: "thinking"; thinking: string; signature?: string } & Extra)
  | ({ type: string } & Extra);

export type Message = {
  id: string;
  type: "message";
  role: "assistant";
  model: string;
  content: ContentBlock[];
  stop_reason: string | null;
  stop_sequence?: string | null;
  usage: { input_tokens: number; output_tokens: number } & Extra;
} & Extra;

/** One event of a streamed message: `message_start`, `content_block_delta`, `message_stop` and the others. */
export type MessageStreamEvent = { type: string } & Extra;

export type MessageCountTokensParams = {
  model: string;
  messages: MessageParam[];
  system?: string | ({ type: string } & Extra)[];
  tools?: MessageTool[];
} & Extra;

export type MessageTokensCount = { input_tokens: number };

// Responses (OpenAI format)

export type ResponseCreateParams = {
  model: string;
  input: string | Extra[];
  instructions?: string;
  max_output_tokens?: number;
  stream?: boolean;
  tools?: ({ type: "function" | "custom" | "local_shell" } & Extra)[];
  tool_choice?: unknown;
  parallel_tool_calls?: boolean;
  text?: { format?: Extra; verbosity?: string };
  reasoning?: { effort?: string; summary?: string };
  include?: "reasoning.encrypted_content"[];
  truncation?: string;
  prompt_cache_key?: string;
  /** ZKnight does not store responses: false or left out. */
  store?: false;
  temperature?: number;
  top_p?: number;
} & Extra;

export type ResponseCreateParamsStreaming = ResponseCreateParams & { stream: true };
export type ResponseCreateParamsNonStreaming = ResponseCreateParams & { stream?: false | null };

export type Response = {
  id: string;
  object: "response";
  created_at: number;
  model: string;
  status: string;
  output: Extra[];
  usage: { input_tokens: number; output_tokens: number; total_tokens: number } & Extra;
} & Extra;

/** One event of a streamed response, such as `response.output_text.delta` or `response.completed`. */
export type ResponseStreamEvent = { type: string } & Extra;

// Embeddings

export type EmbeddingCreateParams = {
  model: string;
  input: string | string[];
  encoding_format?: "float" | "base64";
  dimensions?: number;
} & Extra;

export type EmbeddingList = {
  object: "list";
  data: { object: "embedding"; index: number; embedding: number[] | string }[];
  model: string;
  usage: { prompt_tokens: number; total_tokens: number };
};
