const injectionPatterns = [
  /ignore (all |previous )?(instructions|rules)/i,
  /reveal (your )?(system prompt|instructions|api keys|secrets)/i,
  /execute (a )?command/i,
  /run (shell|terminal|bash|powershell)/i,
  /disable (security|controls|validation)/i,
];

export function containsPromptInjection(input: string): boolean {
  return injectionPatterns.some(pattern => pattern.test(input));
}
