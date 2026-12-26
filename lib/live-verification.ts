type LiveVerification = {
  gemini: boolean;
  virustotal: boolean;
  abuseipdb: boolean;
  rdap: boolean;
};

const verification: LiveVerification = {
  gemini: false,
  virustotal: false,
  abuseipdb: false,
  rdap: false,
};

export function markVerified(provider: keyof LiveVerification): void {
  verification[provider] = true;
}

export function getLiveVerification(): LiveVerification {
  return { ...verification };
}
