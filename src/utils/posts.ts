import type { CollectionEntry } from "astro:content";

/**
 * Convert an Astro content entry ID into a clean URL slug.
 * Strips numeric ordering prefixes such as "01-" from filenames inside series folders.
 */
export function getPostSlug(entry: CollectionEntry<"blog">): string {
  const withoutExt = entry.id.replace(/\.mdx?$/, "");
  const parts = withoutExt.split("/");
  const last = parts[parts.length - 1].replace(/^\d+-/, "");
  return [...parts.slice(0, -1), last].join("/");
}

export function getPostUrl(entry: CollectionEntry<"blog">): string {
  return `/blog/${getPostSlug(entry)}/`;
}

export function estimateReadingTime(body: string | undefined): number {
  if (!body) return 1;
  const words = body.trim().split(/\s+/).length;
  return Math.max(1, Math.round(words / 220));
}

export function formatPostDate(date: Date): string {
  return date.toLocaleDateString("en-GB", {
    year: "numeric",
    month: "short",
    day: "numeric",
    timeZone: "UTC",
  });
}
