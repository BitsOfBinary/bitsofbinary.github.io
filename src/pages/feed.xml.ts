import rss from "@astrojs/rss";
import type { APIContext } from "astro";
import { getCollection } from "astro:content";
import { getPostUrl } from "../utils/posts";

export async function GET(context: APIContext) {
  const posts = await getCollection("blog", ({ data }) => !data.draft);
  const sorted = posts.sort((a, b) => b.data.pubDate.valueOf() - a.data.pubDate.valueOf());

  return rss({
    title: "BitsOfBinary",
    description:
      "Threat intelligence, malware reverse engineering, and YARA detection engineering notes by BitsOfBinary.",
    site: context.site ?? "https://bitsofbinary.github.io",
    items: sorted.map((post) => ({
      title: post.data.series
        ? `100 Days of YARA (Part ${post.data.part}): ${post.data.title}`
        : post.data.title,
      pubDate: post.data.pubDate,
      description: post.data.description,
      link: getPostUrl(post),
      categories: post.data.tags,
    })),
  });
}
