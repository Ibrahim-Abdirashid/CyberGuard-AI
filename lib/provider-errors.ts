export type ProviderError = {
  message: string;
  statusCode?: number;
};

export function describeGeminiError(error: unknown): ProviderError {
  if (!error || typeof error !== "object") {
    return { message: "Gemini request failed. Check provider access and network connectivity." };
  }

  const candidate = error as { statusCode?: unknown; status?: unknown; name?: unknown };
  const statusCode = typeof candidate.statusCode === "number"
    ? candidate.statusCode
    : typeof candidate.status === "number"
      ? candidate.status
      : undefined;

  if (statusCode === 401 || statusCode === 403) {
    return { message: "Gemini rejected the configured credentials.", statusCode };
  }
  if (statusCode === 429) {
    return { message: "Gemini quota or rate limit reached.", statusCode };
  }
  if (statusCode === 404) {
    return { message: "The configured Gemini model is unavailable or not found.", statusCode };
  }

  const name = typeof candidate.name === "string" ? candidate.name : "";
  if (name === "AbortError" || name === "TimeoutError") {
    return { message: "Gemini request timed out.", statusCode };
  }

  return {
    message: "Gemini request failed. Check model access, provider availability, quota, or network connectivity.",
    statusCode,
  };
}
