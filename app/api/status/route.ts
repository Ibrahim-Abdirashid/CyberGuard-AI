export const dynamic = "force-dynamic";
import { lookupRDAP } from "@/lib/provider-clients";
import { getLiveVerification } from "@/lib/live-verification";
export async function GET(){
  const rdap=await lookupRDAP("example.com");
  const verified=getLiveVerification();
  if(rdap.ok)verified.rdap=true;
  return Response.json({
    gemini:Boolean(process.env.GOOGLE_GENERATIVE_AI_API_KEY && process.env.GEMINI_MODEL),
    virustotal:Boolean(process.env.VIRUSTOTAL_API_KEY),
    abuseipdb:Boolean(process.env.ABUSEIPDB_API_KEY),
    rdap:rdap.ok,
    verified,
    verification:verified.gemini||verified.virustotal||verified.abuseipdb||verified.rdap?"live-tested":"credentials-configured-only"
  });
}
