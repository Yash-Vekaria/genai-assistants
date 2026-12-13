"""
Relabel the CSVs produced by parse_flows_to_csvs.py by company ownership.

parse_flows_to_csvs.py marks a request first-party only when the assistant's name appears in
the domain, so e.g. auth.openai.com (ChatGPT) or doubleclick.net (Gemini) end up "third-party"
even though the assistant's own company owns them. This script adds two columns:

  company      the company that owns the domain: Google / OpenAI / Brave from COMPANY_DOMAINS below,
               otherwise the owner listed in DuckDuckGo Tracker Radar (ddg_domain_map.json),
               otherwise "Unknown"
  party_level  assistant     the assistant's own service (chatgpt.com, gemini.google.com, ...)
               same-company  other domains owned by the assistant's company
               third-party   everything else

Domains match on themselves and their subdomains (auth.openai.com matches openai.com).
The original CSVs are not modified; labeled copies go to outputs/labeled/<assistant>/.

Usage:
    python label_parties.py gemini chatgpt     # specific assistants
    python label_parties.py                    # every assistant below that has an outputs/ folder
"""
import csv
import json
import os
import sys

csv.field_size_limit(sys.maxsize)

# Domain -> owner map from DuckDuckGo Tracker Radar:
# https://github.com/duckduckgo/tracker-radar/blob/main/build-data/generated/domain_map.json
# It has no owner for OpenAI's domains, hence the hand-written COMPANY_DOMAINS checked first.
DDG_DOMAIN_MAP = "ddg_domain_map.json"
with open(DDG_DOMAIN_MAP, "r", encoding="utf-8") as f:
    DDG = json.load(f)

# Domains owned by each company (subdomains included).
COMPANY_DOMAINS = {
    "Google": [
        "google.com", "google.ca", "gstatic.com", "googleapis.com", "googleusercontent.com",
        "doubleclick.net", "googleadservices.com", "googlesyndication.com",
        "googletagmanager.com", "google-analytics.com", "googletagservices.com",
        "youtube.com", "ytimg.com",
    ],
    "OpenAI": ["chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com"],
    "Brave": ["brave.com"],
    # gxcorner.games is Opera GX's games portal
    "Opera": ["opera.com", "opera-api.com", "opera-api2.com", "operacdn.com", "opera.software", "gxcorner.games"],
}

# Each assistant: its company, and the hosts that make up the assistant's own service.
ASSISTANTS = {
    "gemini": {"company": "Google",
               "service": ["gemini.google.com", "geminiweb-pa.clients6.google.com", "gemini.gstatic.com"]},
    "chatgpt": {"company": "OpenAI", "service": ["chatgpt.com"]},
    "leo": {"company": "Brave", "service": ["ai-chat.bsg.brave.com"]},
    # Opera AI (Opera GX): prompts go to composer.opera-api.com/api/v2/a-chat
    "opera": {"company": "Opera", "service": ["composer.opera-api.com", "composer-cms.opera-api.com"]},
}

OUTPUT_ROOT = "./outputs"
LABELED_ROOT = os.path.join(OUTPUT_ROOT, "labeled")


def matches(host, domain):
    return host == domain or host.endswith("." + domain)


def company_of(host):
    for company, domains in COMPANY_DOMAINS.items():
        if any(matches(host, d) for d in domains):
            return company
    # Try the host, then each parent domain (a.b.example.com -> b.example.com -> example.com)
    parts = host.split(".")
    for i in range(len(parts) - 1):
        entry = DDG.get(".".join(parts[i:]))
        if entry:
            return entry.get("displayName") or entry.get("entityName") or "Unknown"
    return "Unknown"


def party_level(host, company, assistant):
    info = ASSISTANTS[assistant]
    if any(matches(host, s) for s in info["service"]):
        return "assistant"
    if company == info["company"]:
        return "same-company"
    return "third-party"


def label_assistant(assistant):
    in_dir = os.path.join(OUTPUT_ROOT, assistant)
    out_dir = os.path.join(LABELED_ROOT, assistant)
    if not os.path.isdir(in_dir):
        print(f"skip {assistant}: no {in_dir}")
        return
    os.makedirs(out_dir, exist_ok=True)

    for filename in sorted(os.listdir(in_dir)):
        if not filename.endswith(".csv"):
            continue
        counts = {"assistant": 0, "same-company": 0, "third-party": 0}
        with open(os.path.join(in_dir, filename), newline="", encoding="utf-8") as fin, \
             open(os.path.join(out_dir, filename), "w", newline="", encoding="utf-8") as fout:
            reader = csv.DictReader(fin)
            fields = list(reader.fieldnames)
            pos = fields.index("contacted_party") + 1
            fields[pos:pos] = ["company", "party_level"]
            writer = csv.DictWriter(fout, fieldnames=fields, lineterminator="\n")
            writer.writeheader()
            for row in reader:
                host = row["request_domain"].lower()
                row["company"] = company_of(host)
                row["party_level"] = party_level(host, row["company"], assistant)
                counts[row["party_level"]] += 1
                writer.writerow(row)
        print(f"{assistant}/{filename}: {counts}")


if __name__ == "__main__":
    names = [a.lower() for a in sys.argv[1:]] or list(ASSISTANTS)
    unknown = [a for a in names if a not in ASSISTANTS]
    if unknown:
        print(f"unknown assistant(s): {unknown}; add them to ASSISTANTS first")
        sys.exit(1)
    for name in names:
        label_assistant(name)
