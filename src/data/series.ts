export interface SeriesMeta {
  id: string;
  title: string;
  subtitle: string;
  description: string;
  tags: string[];
  year: number;
}

export const SERIES_MAP: Record<string, SeriesMeta> = {
  "100-days-of-yara-2023": {
    id: "100-days-of-yara-2023",
    title: "100 Days of YARA",
    subtitle: "From YARA module internals and LNK parsing to AcidBox malware signaturing",
    description:
      "A 10-part consolidated deep dive covering 100 consecutive days of YARA research: writing the official LNK parser module, string atom scoring, math and entropy performance, file format classification, and end-to-end rule engineering for the AcidBox framework.",
    tags: [
      "YARA",
      "LNK",
      "Malware Analysis",
      "Detection Engineering",
      "Reverse Engineering",
    ],
    year: 2023,
  },
};

export function getSeriesMeta(id: string): SeriesMeta | undefined {
  return SERIES_MAP[id];
}
