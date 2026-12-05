import { defineCollection, z } from "astro:content";
import { glob } from "astro/loaders";

const blog = defineCollection({
  loader: glob({ pattern: "**/*.md", base: "./src/content/blog" }),
  schema: z.object({
    title: z.string(),
    description: z.string(),
    pubDate: z.coerce.date(),
    tags: z.array(z.string()).default([]),
    series: z.string().optional(),
    part: z.number().optional(),
    dayRange: z.string().optional(),
    embed: z.enum(["ransomware-race"]).optional(),
    draft: z.boolean().default(false),
  }),
});

export const collections = { blog };
