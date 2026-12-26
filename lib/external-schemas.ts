import { z } from "zod";

export const GeminiAnalysisSchema = z.object({
  observations: z.array(z.object({
    evidenceId: z.string().uuid(),
    interpretation: z.string().min(1).max(500),
  })).max(8),
});

export const VirusTotalResponseSchema = z.object({
  data: z.object({
    attributes: z.object({
      last_analysis_stats: z.object({
        malicious: z.number().int().nonnegative(),
        suspicious: z.number().int().nonnegative().optional(),
        harmless: z.number().int().nonnegative().optional(),
        undetected: z.number().int().nonnegative().optional(),
      }).partial({ suspicious: true, harmless: true, undetected: true }),
    }),
  }),
});

export const AbuseIPDBResponseSchema = z.object({
  data: z.object({
    abuseConfidenceScore: z.number().int().min(0).max(100),
    totalReports: z.number().int().nonnegative().optional(),
  }),
});

export const RDAPResponseSchema = z.object({
  objectClassName: z.string(),
  events: z.array(z.object({
    eventAction: z.string().optional(),
    eventDate: z.string().optional(),
  })),
  nameservers: z.array(z.object({
    ldhName: z.string().optional(),
  })).optional(),
});
