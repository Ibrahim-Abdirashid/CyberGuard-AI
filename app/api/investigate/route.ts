import { z } from "zod";
import { validateInput } from "@/lib/analysis";
import { liveInvestigation } from "@/lib/agent";
import { rateLimit } from "@/lib/rate-limit";
import { describeGeminiError } from "@/lib/provider-errors";
export const runtime="nodejs";
export const maxDuration=60;
const schema=z.object({kind:z.enum(["email","url","ip"]),input:z.string().min(1).max(12000),consent:z.boolean()});
export async function POST(request:Request){
  try{
    const contentLength=request.headers.get("content-length");
    if(contentLength && Number(contentLength)>16_384)return Response.json({error:"Request body too large."},{status:413});
    const requiredKey=process.env.CYBERGUARD_API_KEY;
    if(requiredKey){
      const supplied=request.headers.get("x-api-key");
      if(!supplied||supplied!==requiredKey)return Response.json({error:"Authentication required."},{status:401});
    }
    const forwarded=request.headers.get("x-forwarded-for");
    const clientKey=(forwarded?.split(",")[0]?.trim())||request.headers.get("x-real-ip")||"local";
    const limit=rateLimit(clientKey,10,60_000);
    if(!limit.allowed){
      return Response.json({error:"Too many investigation requests."},{status:429,headers:{"Retry-After":String(limit.retryAfterSeconds)}});
    }
    let body:unknown;
    try{body=await request.json();}catch{return Response.json({error:"Invalid JSON request."},{status:400});}
    const parsed=schema.safeParse(body);
    if(!parsed.success)return Response.json({error:"Invalid investigation request."},{status:400});
    const {kind,input,consent}=parsed.data;
    const error=validateInput(kind,input);
    if(error)return Response.json({error},{status:400});
    if(!consent)return Response.json({error:"Approve sharing derived indicators before starting live analysis."},{status:400});
    if(!process.env.GOOGLE_GENERATIVE_AI_API_KEY||!process.env.GEMINI_MODEL)return Response.json({error:"Configure Gemini key and model on the server first."},{status:503});
    return Response.json(await liveInvestigation(kind,input));
  }catch(error){
    const providerError=describeGeminiError(error);
    return Response.json({error:providerError.message,providerStatus:providerError.statusCode},{status:providerError.statusCode===429?429:providerError.statusCode===401||providerError.statusCode===403?503:502});
  }
}
