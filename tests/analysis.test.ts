import test from "node:test";
import assert from "node:assert/strict";
import { analyzeLocalEvidence, cleanURL, validateInput, validIP, isPublicIP, extractURLs, extractEmailDomains, SAMPLES } from "../lib/analysis.ts";
test("synthetic email inspection extracts actionable indicators",()=>{
 const evidence=analyzeLocalEvidence("email",SAMPLES.email);
 assert.ok(evidence.some(x=>x.title==="Urgency language"));
 assert.ok(evidence.some(x=>x.title==="Risky attachment metadata"));
 assert.ok(evidence.some(x=>x.title==="Sender and reply-to mismatch"));
 assert.deepEqual(extractEmailDomains(SAMPLES.email),["example.com","example.net"]);
});
test("invalid inputs and credentials rejected",()=>{
 assert.ok(validateInput("url","file:///etc/passwd"));assert.ok(validateInput("url","https://user:pass@example.com/"));assert.ok(validateInput("ip","999.12.2.3"));assert.equal(validateInput("ip","8.8.8.8"),null);
});
test("URLs exclude query and hash before passive check",()=>{assert.equal(cleanURL("https://example.com/path?token=secret#abc"),"https://example.com/path");assert.deepEqual(extractURLs("https://example.com/?x=secret https://example.com/"),["https://example.com/"]);});
test("private and documentation IPs excluded",()=>{for(const ip of ["127.0.0.1","10.0.0.5","192.168.2.2","203.0.113.42","::1","fc00::1","2001:db8::1"])assert.equal(isPublicIP(ip),false);assert.equal(isPublicIP("8.8.8.8"),true);assert.equal(isPublicIP("2606:4700:4700::1111"),true);});
test("IPv4 and IPv6 are validated",()=>{assert.equal(validIP("8.8.8.8"),true);assert.equal(validIP("2606:4700:4700::1111"),true);assert.equal(validIP("999.1.1.1"),false);assert.equal(validIP("not-an-ip"),false);});
test("a benign-looking URL produces no malicious verdict",()=>{assert.ok(analyzeLocalEvidence("url","https://example.com/").every(item=>item.status!=="confirmed"));});
