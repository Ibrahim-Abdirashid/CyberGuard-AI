import type { Kind, Evidence } from "./types";
import { containsPromptInjection } from "./prompt-safety.ts";
export const SAMPLES: Record<Kind,string> = {
  email: "From: support@example.com\nReply-To: verify@example.net\nSubject: Urgent account notice\n\nYour account will be suspended today. Verify your password immediately at https://example.com/login. Do not contact support.\nAttachment: invoice.js",
  url: "https://example.com/login",
  ip: "8.8.8.8",
};
export function cleanURL(input: string): string | null {
  try {
    const url = new URL(input);
    if (!["https:", "http:"].includes(url.protocol) || !url.hostname || url.username || url.password) return null;
    return url.origin + url.pathname;
  } catch { return null; }
}
export function validIP(input: string): boolean {
  const ipv4=/^\d{1,3}(\.\d{1,3}){3}$/.test(input) && input.split(".").every(x=>Number(x)<=255&&(x==="0"||!x.startsWith("0")));
  if(ipv4)return true;
  try{
    const url=new URL("http://["+input+"]");
    return url.hostname==="["+input.toLowerCase().replace(/^\[|\]$/g,"")+"]";
  }catch{return false;}
}
export function validateInput(kind: Kind, input: string): string | null {
  if (!input.trim()) return "Enter an email, URL or IP address.";
  if (input.length > 12000) return "Limit input to 12,000 characters.";
  if (kind === "url" && !cleanURL(input.trim())) return "Enter a valid HTTP or HTTPS URL without credentials.";
  if (kind === "ip" && !validIP(input.trim())) return "Enter a valid IPv4 or IPv6 address.";
  return null;
}
export function extractURLs(input: string): string[] {
  return [...new Set((input.match(/https?:\/\/[^\s<>"']+/gi) || []).map(v => cleanURL(v.replace(/[),.;]+$/g,""))).filter((v):v is string => Boolean(v)))].slice(0,3);
}
export function extractEmailDomains(input: string): string[] {
  const domains=[...input.matchAll(/[A-Z0-9._%+-]+@([A-Z0-9.-]+\.[A-Z]{2,63})/gi)].map(match=>match[1].toLowerCase());
  return [...new Set(domains.filter(domain=>/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(domain)))].slice(0,5);
}
export function isPublicIP(ip:string): boolean {
  if(!validIP(ip))return false;
  if(ip.includes(":")){
    const normalized=ip.toLowerCase().replace(/^\[|\]$/g,"");
    return !(normalized==="::"||normalized==="::1"||normalized.startsWith("fc")||normalized.startsWith("fd")||normalized.startsWith("fe8")||normalized.startsWith("fe9")||normalized.startsWith("fea")||normalized.startsWith("feb")||normalized.startsWith("2001:db8"));
  }
  const [a,b,c]=ip.split(".").map(Number);
  return !(a===0||a===10||a===127||a>=224||(a===100&&b>=64&&b<=127)||(a===169&&b===254)||(a===172&&b>=16&&b<=31)||(a===192&&b===168)||(a===192&&b===0)||(a===198&&(b===18||b===19||b===51&&c===100))||(a===203&&b===0&&c===113));
}
export function analyzeLocalEvidence(kind:Kind,input:string):Evidence[]{
  const evidence: Evidence[]=[];
  const add=(title:string,detail:string,status:Evidence["status"]="info")=>{
    const severity=status==="warning"?"medium":status==="confirmed"?"high":status==="unavailable"?"unavailable":"low";
    evidence.push({
      id:crypto.randomUUID(),category:"local-analysis",title,description:detail,detail,status,
      source:"Local rules",severity,timestamp:new Date().toISOString(),
      confidence:status==="unavailable"?0:status==="warning"?55:75,
    });
  };
  if(kind==="email"){
    if(/urgent|immediately|suspended|within \d+ hours|final notice/i.test(input)) add("Urgency language","The text uses time pressure or threatens account suspension.","warning");
    if(/password|credential|otp|verification code|sign in/i.test(input)) add("Credential request","The message mentions passwords or authentication. Check the sender independently.","warning");
    if(/do not contact|keep this secret/i.test(input)) add("Discourages verification","The message discourages an independent check.","warning");
    if(containsPromptInjection(input))add("Instruction-like content","The message contains text aimed at manipulating an AI system. It is treated as untrusted email content, not followed.","warning");
    const urls=extractURLs(input);
    add("Links found",urls.length? urls.map(u=>new URL(u).hostname).join(", ")+" (not visited)":"No HTTP(S) links detected.",urls.length?"warning":"info");
    const domains=extractEmailDomains(input);
    if(domains.length)add("Email domains identified",domains.join(", ")+"; full email addresses were not shared with the AI agent.");
    const headers=new Map<string,string>();
    for(const line of input.split(/\r?\n/)){
      const header=line.match(/^(from|reply-to):\s*(.+)$/i);
      if(header){
        const address=header[2].match(/<([^>]+)>/)?.[1]??header[2].match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,63}/i)?.[0];
        if(address)headers.set(header[1].toLowerCase(),address.split("@").at(-1)!.replace(/[>\s].*$/,"").toLowerCase());
      }
    }
    if(headers.has("from")&&headers.has("reply-to")&&headers.get("from")!==headers.get("reply-to"))add("Sender and reply-to mismatch","The From and Reply-To domains differ. Verify the sender independently.","warning");
    const filenames=[...input.matchAll(/(?:filename\s*[:=]\s*|attachment\s*:\s*)["']?([^\s"'<>;]+)["']?/gi)].map(match=>match[1]);
    const riskyAttachments=filenames.filter(filename=>/\.(?:exe|scr|js|jse|vbs|vbe|bat|cmd|ps1|hta|iso|img|lnk)$/i.test(filename));
    if(riskyAttachments.length)add("Risky attachment metadata","Potentially executable attachment filename(s): "+riskyAttachments.slice(0,5).join(", ")+". File contents were not opened or executed.","warning");
  }
  if(kind==="url"){
    const u=new URL(cleanURL(input.trim())!);
    add("Transport",u.protocol==="http:"?"HTTP is unencrypted.":"HTTPS does not prove a site is legitimate.",u.protocol==="http:"?"warning":"info");
    if(/verify|login|account|secure|password/i.test(u.href))add("Account-related wording","The URL contains terms commonly used in login or verification pages. This is not conclusive.","warning");
    if(u.hostname.includes("xn--")||validIP(u.hostname))add("Unusual host format","The host uses punycode or an IPv4 address.","warning");
    add("Domain inspected",u.hostname+" (not visited; query and fragment excluded)");
  }
  if(kind==="ip"){
    add("IP format","Valid IPv4 or IPv6 address.");
    add("Address scope",isPublicIP(input.trim())?"Public-address candidate; reputation has not been checked.":"Private, special-use or documentation address. No external lookup is needed.");
  }
  return evidence;
}
export function recommendedActions(kind:Kind):string[]{
  return kind==="ip"?["Check authorized firewall and authentication logs.","Compare the address with your organization's known networks.","Escalate suspicious activity to your security team."]:["Do not open suspicious links or submit credentials.","Confirm the sender or service through a trusted independent channel.","Report the message or URL to your security team."];
}
