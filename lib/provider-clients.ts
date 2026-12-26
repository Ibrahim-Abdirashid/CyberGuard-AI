import { AbuseIPDBResponseSchema, RDAPResponseSchema, VirusTotalResponseSchema } from "./external-schemas.ts";

export type ProviderResult = {
  ok: true; status: "available"; detail: string; confidence: number; rawResultReference: string; httpStatus: number;
} | {
  ok: false; status: "unavailable"; detail: string; confidence: 0; rawResultReference?: string; httpStatus?: number;
};

async function parseJson(response: Response): Promise<unknown | null> {
  try { return await response.json(); } catch { return null; }
}

export async function lookupVirusTotal(target: string, apiKey: string, fetcher: typeof fetch = fetch): Promise<ProviderResult> {
  try {
    const id = Buffer.from(target).toString("base64url");
    const response = await fetcher("https://www.virustotal.com/api/v3/urls/"+id, {
      headers: { "x-apikey": apiKey }, redirect: "error",
      signal: AbortSignal.timeout(10_000), cache: "no-store",
    });
    if (response.status === 401 || response.status === 403) return {ok:false,status:"unavailable",detail:"VirusTotal rejected the API key.",confidence:0,httpStatus:response.status};
    if (response.status === 429) return {ok:false,status:"unavailable",detail:"VirusTotal rate limit reached.",confidence:0,httpStatus:response.status};
    if (!response.ok) return {ok:false,status:"unavailable",detail:"VirusTotal returned HTTP "+response.status+".",confidence:0,httpStatus:response.status};
    const parsed = VirusTotalResponseSchema.safeParse(await parseJson(response));
    if (!parsed.success) return {ok:false,status:"unavailable",detail:"VirusTotal returned an invalid or incomplete response.",confidence:0,httpStatus:response.status};
    const stats = parsed.data.data.attributes.last_analysis_stats;
    const suspicious = stats.suspicious ?? 0;
    return {
      ok:true,status:"available",
      detail:stats.malicious+" malicious and "+suspicious+" suspicious engine results. Zero detections do not establish safety.",
      confidence:Math.min(95,60+stats.malicious*3+suspicious),
      rawResultReference:"virustotal:url:"+target,
      httpStatus:response.status,
    };
  } catch {
    return {ok:false,status:"unavailable",detail:"VirusTotal request timed out or the service was unavailable.",confidence:0};
  }
}

export async function lookupAbuseIPDB(ip: string, apiKey: string, fetcher: typeof fetch = fetch): Promise<ProviderResult> {
  try {
    const response = await fetcher("https://api.abuseipdb.com/api/v2/check?ipAddress="+encodeURIComponent(ip)+"&maxAgeInDays=90", {
      headers: { Key: apiKey, Accept: "application/json" }, redirect:"error",
      signal:AbortSignal.timeout(10_000), cache:"no-store",
    });
    if (response.status === 401 || response.status === 403) return {ok:false,status:"unavailable",detail:"AbuseIPDB rejected the API key.",confidence:0,httpStatus:response.status};
    if (response.status === 429) return {ok:false,status:"unavailable",detail:"AbuseIPDB rate limit reached.",confidence:0,httpStatus:response.status};
    if (!response.ok) return {ok:false,status:"unavailable",detail:"AbuseIPDB returned HTTP "+response.status+".",confidence:0,httpStatus:response.status};
    const parsed = AbuseIPDBResponseSchema.safeParse(await parseJson(response));
    if (!parsed.success) return {ok:false,status:"unavailable",detail:"AbuseIPDB returned an invalid or incomplete response.",confidence:0,httpStatus:response.status};
    const data=parsed.data.data;
    return {
      ok:true,status:"available",
      detail:"Abuse confidence score: "+data.abuseConfidenceScore+"/100. Reports: "+(data.totalReports ?? 0)+". A score is not proof of malicious activity.",
      confidence:data.abuseConfidenceScore,
      rawResultReference:"abuseipdb:ip:"+ip,
      httpStatus:response.status,
    };
  } catch {
    return {ok:false,status:"unavailable",detail:"AbuseIPDB request timed out or the service was unavailable.",confidence:0};
  }
}

export async function lookupRDAP(domain: string, fetcher: typeof fetch = fetch): Promise<ProviderResult> {
  if (!/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(domain)) {
    return {ok:false,status:"unavailable",detail:"The domain failed validation before RDAP lookup.",confidence:0};
  }
  try {
    const signal=AbortSignal.timeout(15_000);
    let url=new URL("https://rdap.org/domain/"+encodeURIComponent(domain));
    let response:Response|undefined;
    for(let redirectCount=0;redirectCount<=3;redirectCount++){
      if(url.protocol!=="https:"||url.username||url.password||url.port||!isAllowedRdapHost(url.hostname)){
        return {ok:false,status:"unavailable",detail:"RDAP redirected to a host outside the approved HTTPS registry list.",confidence:0};
      }
      response=await fetcher(url,{headers:{Accept:"application/rdap+json","User-Agent":"CyberGuard-AI/1.0 defensive-security-research"},redirect:"manual",signal,cache:"no-store"});
      if(response.status<300||response.status>399)break;
      const location=response.headers.get("location");
      if(!location)return {ok:false,status:"unavailable",detail:"RDAP returned a redirect without a destination.",confidence:0,httpStatus:response.status};
      if(redirectCount===3)return {ok:false,status:"unavailable",detail:"RDAP exceeded the allowed redirect count.",confidence:0,httpStatus:response.status};
      url=new URL(location,url);
    }
    if (!response) return {ok:false,status:"unavailable",detail:"RDAP did not return a response.",confidence:0};
    if (!response.ok) return {ok:false,status:"unavailable",detail:"RDAP returned HTTP "+response.status+".",confidence:0,httpStatus:response.status};
    const parsed=RDAPResponseSchema.safeParse(await parseJson(response));
    if (!parsed.success) return {ok:false,status:"unavailable",detail:"RDAP returned an invalid or incomplete response.",confidence:0,httpStatus:response.status};
    return {
      ok:true,status:"available",
      detail:"RDAP returned registration metadata. Nameservers listed: "+(parsed.data.nameservers?.length ?? 0)+". Registration data is context, not malicious intent.",
      confidence:80,
      rawResultReference:"rdap:domain:"+domain,
      httpStatus:response.status,
    };
  } catch {
    return {ok:false,status:"unavailable",detail:"RDAP request timed out or the service was unavailable.",confidence:0};
  }
}

function isAllowedRdapHost(hostname:string):boolean{
  const host=hostname.toLowerCase().replace(/\.$/,"");
  return host==="rdap.org"||host.endsWith(".rdap.org")||host==="rdap.verisign.com"||host.endsWith(".rdap.verisign.com");
}
