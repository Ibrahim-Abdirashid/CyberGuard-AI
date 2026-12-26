import { GeminiAnalysisSchema } from "./external-schemas.ts";
import type { Evidence } from "./types";

export function validateGroundedAnalysis(text:string,evidence:Evidence[]):{valid:boolean;text:string}{
  let decoded:unknown;
  try{decoded=JSON.parse(text);}catch{return {valid:false,text:""};}
  const parsed=GeminiAnalysisSchema.safeParse(decoded);
  if(!parsed.success)return {valid:false,text:""};
  const byId=new Map(evidence.map(item=>[item.id,item]));
  const seen=new Set<string>();
  const observations=parsed.data.observations.filter(item=>{
    if(seen.has(item.evidenceId)||!byId.has(item.evidenceId))return false;
    seen.add(item.evidenceId);
    return true;
  });
  return {valid:true,text:observations.map(item=>{
    const source=byId.get(item.evidenceId)!;
    return source.source+" — "+source.title+" ["+source.id+"]: "+item.interpretation;
  }).join("\n")};
}
