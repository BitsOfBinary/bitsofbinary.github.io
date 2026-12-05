---
title: "Visualising Ransomware Leak Site Posts as a Bar Chart Race"
description: "An interactive bar chart race tracking posts on ransomware leak sites to show how groups rise, peak, and fade over time using weekly-refreshed data from Ransomware.live."
pubDate: 2026-12-05
tags: ["Ransomware", "Threat Intelligence", "Data Visualisation"]
embed: "ransomware-race"
---

Ransomware-as-a-Service (RaaS) operations shift drastically over time. A threat actor can dominate the ecosystem for a year, and then suddenly splinter or disappear after a law-enforcement disruption.

One way to measure these trends is by tracking posts on ransomware/data leak sites to see which groups are most active at any given time. An overall cumulative bar chart can obscure these shifts; a prolific group like LockBit or Conti will have its bar near the top long after it stops posting. Switching to a **rolling window** turns the chart into a live view of which groups were most active over a given time window.

**Note:** ransomware/data leak site posts are a good, but not perfect, measure of how active any one ransomware group is. Some groups may have victims that they don't publish, and in other cases a group may publish multiple victims in one go across a longer time period. This visualisation as such should be used to derive longer term trends. 

## How to Read the Three Views

- **12-Month Rolling (default):** At any point on the timeline, each bar shows the total number of victims a group posted over the **preceding 12 months**. As older posts age out of that 12-month window, inactive or disrupted groups naturally shrink and drop off the chart while newer groups climb past them.
- **3-Month Rolling:** Narrows the window to the **preceding 3 months**. This highlights sharp, short-lived bursts—such as Cl0p's mass-exploitation campaigns (e.g. MOVEit) or immediate drops right after a takedown.
- **All-Time Total:** Shows the **cumulative total** of victim posts since January 2020. Bars only grow and never shrink, useful for comparing overall historical scale rather than recent activity.

> **Interactive tips:** Click any bar to highlight and follow a single threat actor; use `Space` to play/pause, `←` / `→` to step month-by-month, or **Export CSV** to download a CSV for whichever view is active.

## How It Works & Weekly Updates

The chart runs client-side with zero external runtime dependencies and pulls an aggregated monthly dataset maintained in the standalone [ransomware-bar-chart-race](https://github.com/BitsOfBinary/ransomware-bar-chart-race) repository (also available as a [standalone full-page view](https://bitsofbinary.github.io/ransomware-bar-chart-race/)).

Every Monday at `06:00 UTC`, a GitHub Action fetches the latest open victim feed from [Ransomware.live](https://www.ransomware.live/), aggregates monthly counts per threat actor, and updates the static JSON file automatically.

## Methodology & Caveats

- **Attribution & source:** All underlying data comes from [Ransomware.live](https://www.ransomware.live/).
- **Date bucketing:** Entries are bucketed by discovery month (`discovered`, falling back to `published` or `attackdate`) starting from January 2020.
- **Rebrands preserved:** Tracked group names are kept as attributed (for example, `LockBit 2.0` vs. `LockBit 3.0`) so rebranding waves remain visible.
- **Leak-site bias:** Counts represent organisations publicly named on dedicated data leak sites, not total real-world ransomware intrusions or victims who paid before publication.
