---
title: "Ashlar: Structuring AI-Assisted Threat Intelligence Reasoning"
description: "Introducing Ashlar, an approach to agentic threat intelligence that turns AI-assisted research into structured, repeatable assessments analysts can inspect and challenge."
pubDate: 2026-12-30
tags: ["Threat Intelligence", "AI", "Structured Analysis"]
---

**TL;DR:** [Ashlar](https://github.com/BitsOfBinary/ashlar) pairs agentic threat intelligence skills with a deterministic harness: a JSON schema, deterministic checks for structured analytical techniques (SATs), SHA-256 source snapshots, optional blind review, and assumption-level dependency tracking. The goal is to let agents do the analytical heavy lifting while human analysts keep their judgements auditable and in control.

<div class="not-prose" data-pagefind-ignore>
  <a href="https://github.com/BitsOfBinary/ashlar" target="_blank" rel="noopener noreferrer" class="repo-card">
    <span class="repo-card-main">
      <svg class="repo-card-icon" width="20" height="20" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
        <path d="M12 0.297C5.37 0.297 0 5.67 0 12.297c0 5.303 3.438 9.8 8.205 11.385.6.113.82-.258.82-.577 0-.285-.01-1.04-.015-2.04-3.338.724-4.042-1.61-4.042-1.61-.546-1.387-1.333-1.756-1.333-1.756-1.09-.745.083-.729.083-.729 1.205.084 1.84 1.236 1.84 1.236 1.07 1.835 2.809 1.305 3.495.998.108-.776.417-1.305.76-1.605-2.665-.3-5.466-1.332-5.466-5.93 0-1.31.465-2.38 1.235-3.22-.135-.303-.54-1.523.105-3.176 0 0 1.005-.322 3.3 1.23.96-.267 1.98-.399 3-.405 1.02.006 2.04.138 3 .405 2.28-1.552 3.285-1.23 3.285-1.23.645 1.653.24 2.873.12 3.176.765.84 1.23 1.91 1.23 3.22 0 4.61-2.805 5.625-5.475 5.92.42.36.81 1.096.81 2.22 0 1.606-.015 2.896-.015 3.286 0 .315.21.69.825.57C20.565 22.092 24 17.592 24 12.297 24 5.67 18.627.297 12 .297z"/>
      </svg>
      <span>
        <span class="repo-card-title">BitsOfBinary / <strong>ashlar</strong></span>
        <span class="repo-card-desc">Agentic CTI skills and deterministic CLI for structured, auditable threat intelligence assessments.</span>
        <span class="repo-card-meta">Python 3.10+ &middot; Standard library &middot; MIT-0</span>
      </span>
    </span>
    <span class="repo-card-cta">View on GitHub &nearr;</span>
  </a>
</div>

## Intro

I have found myself using AI far more in 2026 for threat intelligence work. Most of that has been, unsurprisingly, for engineering work, but it is getting noticeably better at analysis too. At several stages of the threat intelligence lifecycle, such as collecting information, processing it, and running initial analysis, it would be a waste not to use it.

My hesitation to fully rely on agents for performing assessment work has mostly been based on their written outputs. This is partly because of the writing quality (though this has improved, and can be improved further with skills implementing a style guide, for example), but mostly it is about how much trust I can put in the assessments made. Using a default model with no additions, the reasoning, assumptions, and weighting behind an agent's polished report are opaque.

Perhaps building a framework around this is a naïve attempt to hold on to a bit of control as agents get more capable. As Katie Nickels pointed out in [a very apt LinkedIn post](https://www.linkedin.com/posts/katie-nickels_ive-been-pondering-how-cyber-threat-intelligence-share-7505684017875435521-5HeT/), the future of CTI in the AI era is unclear, and there is a genuine tension between how much we are willing to delegate to AI and where humans need to stay involved. Sierra Karcher's *Analyst in the Loop* post, [*Can AI Develop and Pursue Its Own Intelligence Questions?*](https://www.analystintheloop.ai/can-ai-develop-and-pursue-its-own-intelligence-questions/), pushes on a closely related part of that problem: as AI gets better at developing and pursuing investigative lines of inquiry on its own, how do we keep rigorous intelligence tradecraft in the loop?

[Ashlar](https://github.com/BitsOfBinary/ashlar) is my practical attempt to navigate that balance: let agents do the heavy lifting, while forcing the reasoning, evidence, and human sign-off into something consistent, inspectable, and repeatable.

## Agents Performing Analysis So Far

A default chat window gives you a flat written output fast, and can fail in predictable ways when you feed it real CTI work. Here are a few common examples (not an exhaustive list):

| Risks of vanilla prompting                                          | Why it matters                                                                                                                                                                                                                            |
| :------------------------------------------------------------------ | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Reposted content is counted as corroboration**                    | Three third-party articles summarising a single first-party vendor report look like independent corroboration.                                                                                                                            |
| **Output is written confidently on single-source or tied evidence** | Flat written outputs tend to pick a favourite narrative even when the facts cannot separate two explanations.                                                                                                                             |
| **Guesses are made instead of stopping and clarifying**             | The agent picks an answer without the evidence to back it up, such as deciding whether two intrusions are the same threat actor or separate groups even when decisive technical links are missing. |
| **Forgets what depends on old assumptions**                         | When an upstream claim breaks later, nothing tells you which downstream assessments leaned on it.                                                                                                                                         |

Skills are already a great way to move past vanilla prompting and give AI agents structured analytical techniques (SATs). Several solid community implementations exist, for example:

- [Liberty91LTD/cti-skills](https://github.com/Liberty91LTD/cti-skills)
- [frangelbarrera/osint-agent-skills](https://github.com/frangelbarrera/osint-agent-skills)
- [Blevene/structured-analysis-skill](https://github.com/Blevene/structured-analysis-skill)

These work well for analyst-guided investigations, where you prompt an agent to run a specific technique against a question or set of hypotheses. What is harder is moving to a point where you trust an agent to run analysis more end to end, such as choosing the right technique for the question, checking source independence, stopping when evidence falls short, and saving the output in a structured record you can audit.

Standalone skills used by agents rely on the model to police everything in free-form chat: spotting circular reporting, applying scoring rules consistently, and separating its conclusions from human review. Ashlar pairs agentic skills with deterministic code checks wherever rules can be enforced mechanically.

## Introducing Ashlar

An *ashlar* is a block of hewn stone with straight edges, cut to fit together into load-bearing foundations rather than piled up as rough rubble. That is the mental model I wanted for agentic CTI: turning raw reporting and flat AI write-ups into uniform, interlocking, human-verified assessment blocks that can actually support decisions.

<div class="my-6 flex justify-center">
  <svg xmlns="http://www.w3.org/2000/svg" width="96" height="96" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="butt" stroke-linejoin="miter" stroke-miterlimit="3" role="img" aria-label="Ashlar isometric stone wall icon showing tightly fitted interlocking blocks" class="text-[var(--text-primary)]">
    <title>Ashlar</title>
    <polygon points="3,8.5 17,2.5 21,4.5 21,15 7,21 3,19" />
    <polyline points="3,8.5 7,10.5 21,4.5" />
    <line x1="7" y1="10.5" x2="7" y2="21" />
    <polyline points="3,12 7,14 21,8" />
    <polyline points="3,15.5 7,17.5 21,11.5" />
    <polyline points="10,5.5 14,7.5 14,11" />
    <line x1="10.5" y1="12.5" x2="10.5" y2="16" />
    <line x1="17.5" y1="9.5" x2="17.5" y2="13" />
    <line x1="14" y1="14.5" x2="14" y2="18" />
  </svg>
</div>

Practically, [Ashlar](https://github.com/BitsOfBinary/ashlar) is a local Git repository containing `AGENTS.md` and `SKILL.md` skill files paired with a standard-library Python CLI (`scripts/cti_assess.py`), with no standalone server or built-in LLM API wrapper. You can clone and open it directly in an existing agentic client (such as Claude Code, Codex, Cursor, Gemini CLI, or Antigravity), or copy its skills and CLI into another project workspace so you do not have to switch repos every time. When you ask a plain-language CTI question, your agent follows the skills to do the research and calls the CLI behind the scenes to save hashed snapshots, validate the JSON record, compute deterministic SAT checks, and render briefs.

By default it uses public OSINT and user-supplied files, or you can opt into internal tools such as TIPs, SIEMs, or MCP servers via [`templates/requirements.md`](https://github.com/BitsOfBinary/ashlar/blob/main/templates/requirements.md). That file also gives the agent explicit OPSEC and TLP query instructions: never sending internal telemetry, unpublished IOCs, victim identifiers, or `TLP:AMBER`/`TLP:RED` artefacts to external web searches or public enrichment APIs.

Because `templates/requirements.md` is Markdown guidance read by the model rather than a network block, working with `TLP:AMBER`/`TLP:RED` material or victim telemetry still requires an approved or local AI setup alongside your usual network and tool controls. Ashlar's Python CLI mechanically enforces what can be checked locally: blocking a draft from being marked for wider sharing than its most sensitive source allows, zero-weighting any sources tagged as reposts, verifying SHA-256 source snapshots, calculating ACH scores, and stripping AI conclusions in blind review views.

The diagram below comes directly from the [Ashlar repository](https://github.com/BitsOfBinary/ashlar) and shows the high-level flow from raw sources through structured assessment to human sign-off.

```mermaid
flowchart TD
    subgraph S1 ["1. Evidence Sources"]
        E["External reports, TIPs, SIEM queries, or local files<br>(plus optional hashed source snapshots)"]
    end

    subgraph S2 ["2. Structured Assessment - Single JSON Record"]
        CTX["Decision Context & Neutral Evidence<br>Who needs the answer, what changes, and facts without spin"]
        SAT["Question-Matched Analysis<br>Only the SATs that fit the question + links to related records"]
        DRAFT["Draft Claim & AI Judgment<br>Source-cited conclusion (kept separate from final call)"]
        GAP["Collection-Gap Stop<br>Explicit pause when decisive evidence is missing"]

        CTX --> SAT
        SAT --> DRAFT
        SAT -.->|"missing decisive evidence"| GAP
    end

    subgraph S3 ["3. Human Review & Audit Log"]
        REV["Human Review & Sign-Off<br>(Transparent by default; optional --blind)<br>Append-only decisions (endorse, amend, reject, defer)<br>recording which evidence and assumptions were checked"]
        OUT["Audit & Calibration Trail<br>AI-vs-human diff, accuracy tracking, and impact analysis"]
        REV --> OUT
    end

    E -->|"neutral facts + snapshots"| CTX
    DRAFT -->|"brief (or --blind)"| REV
    GAP -.->|"collection tasking"| REV
```

Under the hood, a few design choices set it apart from simply pasting a structured prompt into a chat window:

1. **Phase-locked, adaptive pipeline.** Rather than generating a hypothesis first and cherry-picking evidence to fit it, Phase 1 captures neutral evidence without labelling it for or against a conclusion, saves local SHA-256-verified snapshots, and flags reposted or derivative reporting. Phase 2 then picks only the SATs that fit the question and what decision is at stake (deliberately skipping Analysis of Competing Hypotheses for daily triage, overlapping threat actor handoffs, or 12-month forecasts), or pauses cleanly on a collection gap when decisive evidence falls short. Only after Phase 2 locks does Phase 3 pull the evidence and SAT outputs together into a written claim and draft judgement. You can see the full phase-by-phase routing diagram in the [Appendix](#appendix-phase-locked-routing-sequence).
2. **Progressive rigour (Tiers 1 to 3).** The goal is to match analytical effort to what is actually at stake, scaling from a quick five-minute check on an incoming blog or alert up to high-impact investigations without forcing every question through the same heavy process:
   - **Tier 1 (quick triage):** A lightweight Quality of Information check only, with no ACH matrices or heavy SAT overhead.
   - **Tier 2 (compounding memory):** Saved records feed a local searchable index and assumption graph so your agent stops contradicting earlier calls and flags affected downstream work when premises break.
   - **Tier 3 (opt-in rigour):** Full deterministic ACH matrices, strict blind review, calibration tracking, and optional governance or export hooks when the stakes justify the effort, such as active incident support, contested threat actor attribution, or executive briefings.
3. **Built on existing tradecraft.** Ashlar reuses established CTI vocabulary and methods rather than inventing new ones: the [UK PHIA probability yardstick](https://www.gov.uk/government/publications/explaining-uncertainty-in-uk-intelligence-assessment/explaining-uncertainty-in-uk-intelligence-assessment), [NATO AJP-2.1 Admiralty grading](https://en.wikipedia.org/wiki/Admiralty_code) (`A` to `F` by `1` to `6`), [US ICD 203](https://www.dni.gov/files/documents/ICD/ICD-203.pdf) and [ICD 206](https://www.dni.gov/files/documents/ICD/ICD-206.pdf) sourcing principles, the [Diamond Model](https://www.activeresponse.org/wp-content/uploads/2013/07/diamond.pdf), and [Heuer & Pherson SATs](https://www.cia.gov/resources/csi/books-monographs/a-tradecraft-primer-structured-analytic-techniques-for-improving-intelligence-analysis/). It is meant to sit alongside TIPs like OpenCTI, MISP, and Vertex Synapse rather than replacing them.
4. **You never write or edit the JSON.** Although canonical records are stored as JSON for schema validation and deterministic tooling, analysts are not meant to hand-edit them. Your agent maintains the JSON behind the scenes. You interact through plain chat, rendered Markdown briefs (full audit views, concise stakeholder briefs, or blind review views), or the optional local web interface (no external dependencies).

## Keeping Humans in the Loop: Review, Anti-Anchoring and Audit Trail

Saving an AI's reasoning only helps if the human review step means something more than clicking "approve". Ashlar enforces a few simple guardrails here:

- **Original AI calls are never overwritten.** The AI's draft call and the final human-approved call are stored side by side. When a human amends a judgement, such as lowering the probability or overriding an ACH cell, the original AI draft stays intact in the audit log. That enables override tracking over time and optional [Brier calibration](https://doi.org/10.1175/1520-0493(1950)078%3C0001:VOFEIT%3E2.0.CO;2) (a standard way of scoring how well probability estimates match real-world outcomes, where lower scores mean better calibration) on claims with clean binary outcomes.
- **Transparent by default; strict blind review when stakes demand it.** There is an unavoidable tradeoff between speed and independence: showing the full brief first helps analysts read, learn, and triage quickly, at the risk of anchoring on the AI's conclusion. Ashlar therefore defaults to transparent briefs, with an opt-in strict blind mode for Tier 3 calls, exact ties, contested attributions, or sampled QA. That blind view hides the AI's narrative, probability, confidence, ACH cell scores, local Key Assumptions Check statements, and model provenance until you record your own judgement.
- **Verification means citing what you checked.** Instead of a generic "reviewed" checkbox, approving or amending a record requires citing the exact pieces of evidence you spot-checked, plus any assumptions reviewed. On Tier 3 or high-stakes records, failing to review a high-fragility assumption blocks endorsement.

If you prefer reviewing visually instead of reading Markdown in a terminal, Ashlar includes an optional local web interface (`python scripts/cti_assess.py serve --dir examples --open`). It lets you browse assessments, inspect evidence and matrices, and toggle between transparent and blind review modes. All of the screenshots below come from this web interface, which reads directly from the same local JSON files on disk, so everything shown is also available through rendered Markdown briefs and the CLI.

![Ashlar local web interface showing the transparent review view for ASM-2026-001 v2, including the human amendment diff and verified outcome](../../assets/images/ashlar/ashlar-promptlock-amended-dark.png)

*Transparent review view for `ASM-2026-001` v2 in the local web interface: the verdict, evidence citations, verified outcome, and original AI call stay visible alongside the human amendment.*

![Ashlar local web interface in strict blind review mode for ASM-2026-002, hiding the AI verdict and randomising decision paths](../../assets/images/ashlar/ashlar-blind-review-dark.png)

*Strict blind review mode for `ASM-2026-002`: the queue collapses, AI conclusions are hidden, decision paths are randomised, and at least one source must be spot-checked before revealing the AI draft.*

## Examples in Practice

The repository ships a suite of worked examples built from real 2025/26 threat intelligence reporting in the [`examples/` directory](https://github.com/BitsOfBinary/ashlar/tree/main/examples) (`ASM-2026-001` through `ASM-2026-007`, eight records total counting both versions of PromptLock). For transparency: `ASM-2026-002` through `ASM-2026-007` are intentionally left as unreviewed AI drafts, while `ASM-2026-001` v2 demonstrates the full human-amended lifecycle.

### 1. Catching Circular Reporting: PromptLock

*Question: Does reporting on PromptLock ("first AI-powered ransomware") indicate an active in-the-wild campaign warranting urgent SOC and detection-engineering reprioritisation?* ([`ASM-2026-001` v1](https://github.com/BitsOfBinary/ashlar/blob/main/examples/promptlock-circularity-audit.json) → [v2](https://github.com/BitsOfBinary/ashlar/blob/main/examples/promptlock-circularity-audit-v2.json))

- **The risk with vanilla prompting:** Without explicit source-independence checks, a model can treat [ESET's PromptLock report](https://www.welivesecurity.com/en/ransomware/first-known-ai-powered-ransomware-uncovered-eset-research/), secondary trade-press summaries, and social/forum reposts as multiple corroborating sources confirming a live threat, nudging a team to interrupt its work for emergency detections (even if stronger models can sometimes reason around this on their own).
- **What Ashlar does:** Runs Quality of Information, Deception Check, Key Assumptions Check, and Indicators and Signposts (concrete, observable future events that would strengthen, weaken, or overturn an assessment if they happen). It skips ACH, since this is corroboration and "hype" triage rather than competing actor attribution. It flags the illustrative secondary trade-press digest (`E2`) and forum reposts (`E3`) as derived from ESET (`E1`), collapsing apparent volume down to 2 independent sources across four items (ESET plus an illustrative local baseline, `E4`). That leaves v1 at *unlikely* with *low* confidence, keeping day-to-day work intact with lightweight signpost monitoring.
- **Human amendment without losing history:** When [NYU Tandon's *Ransomware 3.0* paper](https://arxiv.org/abs/2508.20444) clarified PromptLock was an academic lab prototype, Ashlar superseded v1 (preserving it verbatim), appended the paper as `E5`, triggered signpost `S2`, and recorded a human amendment in the [v2 assessment](https://github.com/BitsOfBinary/ashlar/blob/main/examples/promptlock-circularity-audit-v2.json) shifting the call to *remote chance* with *high* confidence (outcome: falsified). Keeping the original AI call intact lets Ashlar score both drafts over time with Brier calibration, showing whether your AI drafts are consistently overconfident or underconfident and where human overrides actually help. As a quick demo of that tracking, running `python scripts/cti_assess.py calibration --dir examples` reports `0.09` for the pre-paper AI draft and `0.0006` for the post-paper human amendment (a delta of `-0.0894` across the 1 resolved example). Of course, the human had already read the paper confirming PromptLock was a prototype when making that edit, so this is not a fair test of human vs. AI accuracy; it just demonstrates how the tracking works. Five other examples remain unresolved, while `ASM-2026-004` is excluded from Brier scoring because it halted on a collection gap with no probability. One unanchored blind review is recorded.

For an even lighter Tier 1 example, [`ASM-2026-006`](https://github.com/BitsOfBinary/ashlar/blob/main/examples/clickfix-lure-triage.json) triages [Microsoft's August 2025 ClickFix overview](https://www.microsoft.com/en-us/security/blog/2025/08/21/think-before-you-clickfix-analyzing-the-clickfix-social-engineering-technique/) using Quality of Information only, with no ACH, Key Assumptions Check, Devil's Advocacy, or signposts, showing the workflow scales down as well as up.

### 2. Breaking an Attribution Tie: UNC6201 / GRIMBOLT

*Question: Is UNC6201 (Dell RecoverPoint CVE-2026-22769 / GRIMBOLT) a direct tooling evolution of UNC5221 (BRICKSTORM), a distinct PRC-nexus cluster sharing a quartermaster pipeline, or opportunistic/leaked tooling?*

This Tier 3 attribution assessment ([`ASM-2026-002`](https://github.com/BitsOfBinary/ashlar/blob/main/examples/unc6201-grimbolt-attribution.json)) draws primarily on Google Threat Intelligence Group (GTIG) reporting on [UNC6201 / Dell RecoverPoint](https://cloud.google.com/blog/topics/threat-intelligence/unc6201-exploiting-dell-recoverpoint-zero-day) and [BRICKSTORM / UNC5221](https://cloud.google.com/blog/topics/threat-intelligence/brickstorm-espionage-campaign). It runs Quality of Information, a separate [9-row ACH workpaper](https://github.com/BitsOfBinary/ashlar/blob/main/examples/workpapers/ASM-2026-002.ach.json) (stored in its own file so large matrices do not bloat the main assessment record or eat up an AI client's context window), Key Assumptions Check, Devil's Advocacy, and Indicators and Signposts, testing three hypotheses:

- `H1`: Direct tooling evolution of UNC5221 (BRICKSTORM).
- `H2`: Distinct PRC-nexus cluster sharing a quartermaster or tooling pipeline.
- `H3`: Opportunistic or leaked appliance tooling reused by an unrelated actor.

![Ashlar ACH hypotheses and evidence matrix for ASM-2026-002 showing the 0-0 tie between H1 and H2](../../assets/images/ashlar/ashlar-ach-matrix-dark.png)

*ACH hypotheses and evidence matrix for `ASM-2026-002` in the local web interface, showing the exact `0` to `0` tie between `H1` and `H2` alongside single-vendor (`grp:gtig-mandiant`) tags.*

Instead of smoothing over uncertainty in a flat written report and picking a winner, deterministic ACH scoring surfaces an exact `0` to `0` tie between `H1` and `H2`, while ruling out `H3` with an inconsistency score of `15`. It marks the result as a close call, keeps the draft at *realistic possibility* with *low* confidence, and flags single-source concentration because `E1` through `E8` all trace back to Google Threat Intelligence Group (GTIG).

It also shows why human auditing of LLM-scored matrix cells still matters. In the baseline matrix, `E6` (GTIG's provisional cluster split) and `E8` (no published shared C2, key, or registrar infrastructure) are both scored `N` (neutral / non-diagnostic) against `H1`. Flipping those two cells to `I` (inconsistent) breaks the tie:

```sh
python scripts/cti_assess.py recalc-ach examples/unc6201-grimbolt-attribution.json --override E6:H1=I --override E8:H1=I --reviewer analyst:you --reason "Test sensitivity" --dry-run
```

That shifts the scores from `H1=0, H2=0, H3=15` to **`H1=2, H2=0, H3=15`**:

| State | `H1` | `H2` | `H3` | Leading | Margin | Pivotal rows (vendor group) |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **Baseline** (`E6`, `E8` = `N`) | `0` | `0` | `15` | Tie (`H1` / `H2`) | `0` | None (exact tie) |
| **After override** (`E6`, `E8` = `I`) | `2` | `0` | `15` | `H2` (close call) | `2` | `E6`, `E8` (`gtig-mandiant`) |

Excerpt from the CLI output:

```json
{
  "assessment_id": "ASM-2026-002",
  "scores": { "H1": 2, "H2": 0, "H3": 15 },
  "leading_hypothesis_id": "H2",
  "sensitivity": {
    "score_margin": 2,
    "runner_up_hypothesis_id": "H1",
    "close_call": true,
    "pivotal_evidence_refs": ["E6", "E8"],
    "pivotal_independence_groups": ["gtig-mandiant"]
  }
}
```

Notice the real lesson here: penalising the absence of published infrastructure (`E8`) is itself analytically debatable. In a flat written report, that judgement call gets buried in text, or left unsaid altogether. Inside a deterministic matrix, it is visible, challengeable, and immediately shows that both decisive pieces of evidence come from one vendor.

### 3. Knowing When to Stop and Tracking Dependencies

Two other mechanics stand out once you look past single assessments.

**Stopping on a collection gap (UNC6040 and UNC6240):** In [`ASM-2026-004`](https://github.com/BitsOfBinary/ashlar/blob/main/examples/unc6040-unc6240-handoff-gap.json), based on GTIG's [*The Cost of a Call*](https://cloud.google.com/blog/topics/threat-intelligence/cost-of-a-call-voice-phishing-data-extortion) and [UNC6040 hardening guidance](https://cloud.google.com/blog/topics/threat-intelligence/unc6040-proactive-hardening-recommendations), the question is whether Salesforce vishing cluster UNC6040 and UNC6240, an extortion cluster that appeared months later targeting those same victims, should be merged or treated as an access-broker handoff. Ashlar skips ACH here because a handoff versus a single-actor merge is not mutually exclusive. Instead, it routes Quality of Information, Diamond Model clustering, Chronology, and Key Assumptions Check, and then halts cleanly on a **collection gap** (meaning it records no probability or confidence rating rather than guessing) while listing three specific gaps to close: infrastructure or wallet linkage, operator communications, and victim Salesforce OAuth logs. Crucially, it does not leave SOC and IR teams empty-handed. Alongside the halt, it records an **interim posture** with actions defenders can take immediately: allow-list Salesforce Connected App OAuth grants, enforce IP and session limits on Data Loader, and alert on anomalous bulk queries.

**Tracking downstream impact when an assumption breaks (UNC6201 hunt prioritisation):** [`ASM-2026-003`](https://github.com/BitsOfBinary/ashlar/blob/main/examples/virtualization-hunt-prioritization.json) asks a practical engineering question: should detection and hardening teams prioritise narrow GRIMBOLT and BRICKSTORM malware signatures, or broader controls around unmonitored edge appliances and ESXi "Ghost NICs"? That decision does *not* depend on who wins the attribution tie between `H1` and `H2` in `ASM-2026-002`, because broad appliance and hypervisor controls stay useful under either explanation. Instead, it links specifically to one operational assumption from `ASM-2026-002` (`A3`): that ESXi Ghost-NIC and Single Packet Authorization (SPA) targeting is a repeatable technique rather than a one-off. You can trace that assumption directly from the CLI:

```sh
python scripts/cti_assess.py blast-radius --target "ASM-2026-002#A3" --dir examples
```

This flags `ASM-2026-003` as impacted (1 downstream record, noted as an unreviewed draft since it has not been formally signed off yet). In practice, this means changing your mind about the attribution tie leaves the engineering recommendation untouched, while breaking the operational assumption immediately surfaces the work that depended on it.

![Ashlar dependency graph tracing assumption ASM-2026-002#A3 to downstream assessment ASM-2026-003](../../assets/images/ashlar/ashlar-graph-blast-radius-dark.png)

*Dependency graph and impact panel tracing assumption `ASM-2026-002#A3` to downstream hunt prioritisation assessment `ASM-2026-003`.*

## Limitations

![xkcd #927: Standards, showing how attempting to create one universal standard often results in one more competing standard](../../assets/images/ashlar/xkcd-927-standards.png)

*Source: [xkcd #927 "Standards"](https://xkcd.com/927/) by Randall Munroe ([CC BY-NC 2.5](https://creativecommons.org/licenses/by-nc/2.5/)).*

A fair question to ask upfront is why we need another structured format at all. Ashlar does introduce its own schema and harness, which is why it leans on existing CTI standards rather than trying to replace them. Even with that choice, five practical limits remain:

1. **SATs do not automatically fix bias or improve accuracy.** Empirical research on ACH, including [Dhami, Belton, & Mandel (2019)](https://doi.org/10.1002/acp.3550) in *Applied Cognitive Psychology* and [Chang, Berdini, Mandel, & Tetlock (2018)](https://doi.org/10.1080/02684527.2017.1400230) in *Intelligence and National Security*, warns that structured matrices do not reliably reduce bias or improve accuracy on their own. In Ashlar, ACH is also strictly penalty-only (`I` scores `1 × weight`, `II` scores `2 × weight` — where `high=3`, `medium=2`, `low=1`, and `zero-circular=0` — while consistent or neutral cells all score `0`) and ignores **base rates**, meaning it does not factor in how common or rare each explanation is in the real world before weighing the evidence. The point of running SATs here is simply to put the reasoning out in the open so human analysts can spot weak framing, circular sources, or dubious scores and challenge them.
2. **Model pretraining and context can still skew results.** Even though Ashlar separates evidence collection from analysis so a model cannot easily work backwards from a conclusion, the model never starts from a blank slate. What an LLM already absorbed during pretraining (especially for older, well-publicised incidents like PromptLock) can bias its judgements before it finishes reading the sources, and cues like blog headlines or URLs can give the conclusion away early. In a single chat window without isolated subagents, earlier messages also stay in context.
3. **Optimising for the checklist instead of the analysis.** Every schema rule, character limit, and validation check creates a risk (similar to [Goodhart's Law](https://en.wikipedia.org/wiki/Goodhart%27s_law)) that an agent spends its effort satisfying formatting rules rather than thinking sceptically about the evidence. Keeping Tier 1 triage lightweight and keeping humans in the review loop helps balance that, though it is something I expect to keep tuning.
4. **Built for solo and small-team use, not a connected enterprise platform yet.** Ashlar stores assessments as local files by design, so multi-user collaboration, shared permissions, and concurrent editing are not part of the core workflow today (small teams can work around this with Git branches and pull requests, though it is not a dedicated team server). Likewise, without continuous, native connections into a TIP or SIEM, monitoring signposts (those concrete future events meant to signal when an assessment needs revisiting) are easy to write down and easy to forget, meaning they will go stale unless you check them manually.
5. **Prompt-guided boundaries and prompt injection.** Ashlar's Python CLI enforces schema rules, maths, snapshot hashes, stripping AI conclusions in blind review mode, and blocking records from being marked for wider sharing than their sources allow, while instructions in `templates/requirements.md` and initial circularity tagging still rely on the model. Whenever an agent with web or tool access reads untrusted threat actor posts or vendor blogs, prompt injection remains a real risk that needs client-level sandboxing and human review.

## Conclusion

I do not expect Ashlar to be a finished or perfect solution. The plan is to keep using it in my day-to-day CTI work to see whether saving structured assessments actually helps, where the purposeful friction feels worthwhile, and how AI models behave when forced to show their working.

Today, it already includes local search and querying, an optional zero-dependency local web interface, offline HTML reports, and an experimental [STIX 2.1](https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html) bundle exporter. If it continues to hold up in practice, the next steps are better native two-way integrations with TIPs and SIEMs, automated signpost monitoring, and shared team dashboards so everything an agent produces is easier to store, query, and review across a team.

If you want to play around with it locally, the repository is MIT-0 licensed, requires only Python 3.10+ (standard library, no required external packages), and works with `SKILL.md` / `AGENTS.md`-compatible AI clients (Claude Code, Codex, Cursor, Gemini CLI, Antigravity):

- **Repository:** [github.com/BitsOfBinary/ashlar](https://github.com/BitsOfBinary/ashlar)
- **Explore the example suite in the local web interface:**

```sh
python scripts/cti_assess.py serve --dir examples --open
```

- **Kick off a real assessment in your AI client:** open the repo and ask something like `"Does this vendor blog introduce anything novel that changes our current detection backlog? [link or local file]"`

## Appendix: Phase-Locked Routing Sequence

For readers who want the detailed view behind the high-level flow chart, this sequence diagram (adapted from [`docs/ai-execution.md`](https://github.com/BitsOfBinary/ashlar/blob/main/docs/ai-execution.md)) shows how Ashlar separates neutral evidence collection, question-matched SATs, and final synthesis.

```mermaid
sequenceDiagram
    participant R as Lead Router<br/>(cti-assess)
    participant E as Phase 1<br/>Neutral Evidence & QoI
    participant S as Phase 2<br/>Question-Matched SATs
    participant Syn as Phase 3<br/>Synthesis & Review

    Note over R,Syn: Phase 0: Check archive index for prior assessments/assumptions + frame decision_context
    R->>E: Extract neutral facts, snapshots & circularity check<br/>(no supports/contradicts tags)
    E-->>R: Locked evidence[], snapshots & QoI artifact
    R->>S: Load full source detail & run<br/>only SATs matching the question
    alt Evidence cannot separate options / key gap missing
        S-->>R: Stop → status: collection-gap + collection_gaps[]<br/>(follow-up queries if configured)
    else Evidence supports a draft call
        S-->>R: Locked SAT JSON<br/>(recalc-ach computes scores + sensitivity)
        R->>Syn: Write evidence-cited claim + ai_judgment<br/>(respect close_call)
        Syn-->>R: Validated assessment → render brief (--blind optional)
    end
```
