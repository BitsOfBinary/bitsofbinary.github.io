export interface WorkItem {
  title: string;
  url: string;
  dateLabel: string;
  year: number;
  venue?: string;
}

export interface ProjectItem {
  title: string;
  language: string;
  url: string;
  description: string;
}

export const PROFILE = {
  handle: "BitsOfBinary",
  tagline: "Threat Intelligence",
  bio: "I have worked in threat intelligence since 2017, specialising in threat actor tracking and malware reverse engineering.",
  aboutBio: [
    "Hi, I'm John (BitsOfBinary). I work in threat intelligence, mostly on the engineering and analysis side, covering threat actor tracking and malware analysis. I currently work for Deliveroo/DoorDash, and was previously at PwC.",
    "This blog is where I write about random topics that interest me. Views and posts here are my own.",
  ],
  focusAreas: [
    {
      label: "Threat Actor Tracking",
      detail: "Longitudinal campaign analysis, infrastructure clustering, and intelligence tradecraft.",
    },
    {
      label: "Malware Reverse Engineering",
      detail: "Static and dynamic dissection of implants, loaders, and custom cryptographic routines.",
    },
    {
      label: "Detection Engineering",
      detail: "Resilient YARA signaturing across strings, metadata, opcodes, and file-format parsers.",
    },
  ],
  socials: [
    { label: "GitHub", href: "https://github.com/BitsOfBinary", handle: "@BitsOfBinary" },
    { label: "X / Twitter", href: "https://x.com/BitsOfBinary", handle: "@BitsOfBinary" },
  ],
};

export const PROJECTS: ProjectItem[] = [
  {
    title: "Ashlar",
    language: "Python",
    url: "https://github.com/BitsOfBinary/ashlar",
    description:
      "Agentic threat intelligence skills paired with a deterministic Python CLI for structured, auditable assessments.",
  },
  {
    title: "YaraBuilder",
    language: "Python",
    url: "https://github.com/BitsOfBinary/yarabuilder",
    description:
      "Open-source Python library for building and managing YARA rules programmatically.",
  },
  {
    title: "YARA LNK Module",
    language: "C",
    url: "https://github.com/VirusTotal/yara/pull/1732",
    description:
      "Wrote a C module for YARA to parse Windows Shortcut (.lnk) files (PR #1732), which was later adapted into the YARA-X lnk module.",
  },
  {
    title: "IIS Helper IDA Pro Plugin",
    language: "Python",
    url: "https://github.com/PwCUK-CTO/iis-helper-plugin",
    description:
      "Sole author of an open-source IDA Pro plugin to automate reverse engineering of native Microsoft IIS modules, released alongside LABScon 2024 research.",
  },
];

export const EXTERNAL_BLOGS: WorkItem[] = [
  {
    title: "COLDWASTREL of space",
    url: "https://www.pwc.com/gx/en/issues/cybersecurity/cyber-threat-intelligence/coldwastrel-space.html",
    dateLabel: "Sep 2024",
    year: 2024,
    venue: "PwC Threat Intelligence",
  },
  {
    title: "What IIS that malware?",
    url: "https://www.pwc.com/gx/en/issues/cybersecurity/cyber-threat-intelligence/what-iis-that-malware.html",
    dateLabel: "Nov 2023",
    year: 2023,
    venue: "PwC Threat Intelligence",
  },
];

export const CONFERENCE_TALKS: WorkItem[] = [
  {
    title:
      "Service a la Russia: A Tasting Course of Intelligence Tradecraft and Russia-based Threat Actor Case Studies",
    url: "https://cyberthreat.io/",
    dateLabel: "Nov 2025",
    year: 2025,
    venue: "CyberThreat",
  },
  {
    title:
      "From Data to Decisions: The Importance of Actionable Threat Intelligence",
    url: "https://bigdatabelfast.com/big-data-belfast-2025/",
    dateLabel: "Oct 2025",
    year: 2025,
    venue: "Big Data Belfast",
  },
  {
    title: "Countering Threat Intelligence Nihilism",
    url: "https://detect.london/",
    dateLabel: "Mar 2025",
    year: 2025,
    venue: "detect.london",
  },
  {
    title: "Knowledge IIS power",
    url: "https://github.com/PwCUK-CTO/labscon-2024-knowledge-iis-power",
    dateLabel: "Sep 2024",
    year: 2024,
    venue: "LABScon",
  },
  {
    title:
      "Brave New World: Understanding the developing techniques of threat actors",
    url: "https://www.crestcon.org/europe/attend-schedule/",
    dateLabel: "May 2023",
    year: 2023,
    venue: "CRESTCon Europe",
  },
  {
    title: "Learning to ChaCha with APT41",
    url: "https://securelist.com/webinars/sas-2021-learning-to-chacha-with-apt41/",
    dateLabel: "Sep 2021",
    year: 2021,
    venue: "Kaspersky SAS",
  },
  {
    title: "xStart when you're ready",
    url: "https://www.youtube.com/watch?v=SuJIJnE_o8U",
    dateLabel: "Jan 2021",
    year: 2021,
    venue: "Talk / Video",
  },
  {
    title:
      "Lazarus’ Dtrack marathon: A retrospective analysis of Dtrack campaigns",
    url: "https://www.youtube.com/watch?v=TKeQ0LgAVQM",
    dateLabel: "Sep 2020",
    year: 2020,
    venue: "Talk / Video",
  },
];

export const WORKSHOPS: WorkItem[] = [
  {
    title: "Yet Another YARA Workshop",
    url: "https://www.first.org/conference/2022/program#pYet-Another-YARA-Workshop",
    dateLabel: "Jun 2022",
    year: 2022,
    venue: "FIRST Conference",
  },
];
