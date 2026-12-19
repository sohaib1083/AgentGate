# AI governance and agent security: market landscape (as of 18 Dec 2026)

Purpose: position AgentGate (runtime gateway between AI agents and payment / fraud-ops tools in Pakistan) against what the market is shipping now, and pick features worth adding.

Method: web search and page fetches on 18 Dec 2026. Primary sources (company sites, YC company pages, press releases, EUR-Lex / Parliament pages, statute text) are preferred. Anything not confirmed from a source is marked **unverified**. Funding totals from data aggregators are left out unless a press release backs them.

---

## 1. Securiti AI (now a Veeam company)

**Ownership.** Veeam signed to buy Securiti AI for USD 1.725B in October 2025 ([Help Net Security, 21 Oct 2025](https://www.helpnetsecurity.com/2025/10/21/veeam-acquires-securiti-ai/)) and **completed the deal on 11 Dec 2025** ([Business Wire](https://www.businesswire.com/news/home/20251211040418/en/Veeam-Completes-Acquisition-of-Securiti-AI-to-Create-the-Industrys-First-Trusted-Data-Platform-for-Accelerating-Safe-AI-at-Scale); [Veeam press release](https://www.veeam.com/company/press-release/veeam-acquires-securiti-ai.html)). Founder Rehan Jalil became Veeam's President of Security and AI. The securiti.ai site now calls it "Securiti, a Veeam company" ([securiti.ai](https://securiti.ai/)).

**What it does for AI governance.**
- **Data Command Graph** (the site now says "DataAI Command Graph"): a knowledge graph that links data, identities, AI models and agents across production and backup systems ([securiti.ai](https://securiti.ai/); [Veeam blog](https://www.veeam.com/blog/veeam-introduces-agent-commander-detect-protect-undo-ai-data-risks.html)).
- **LLM firewalls:** context-aware prompt, retrieval and response firewalls ([securiti.ai](https://securiti.ai/)).
- **AI governance controls** with pages for the EU AI Act and NIST AI RMF, plus claimed OWASP LLM Top 10 coverage ([securiti.ai](https://securiti.ai/)).
- **Agent Commander** (Veeam blog dated 5 Mar 2026, early access, not GA): finds agents, models and the data they connect to; flags "toxic combinations of overpermissioned agents and high-risk data"; applies runtime policy based on data sensitivity, user identity and the agent's intended scope; inspects prompts and retrievals for direct and indirect prompt injection; and can **undo agent mistakes with file-level rollback** ([Veeam blog](https://www.veeam.com/blog/veeam-introduces-agent-commander-detect-protect-undo-ai-data-risks.html)).

**Takeaway for AgentGate:** Securiti/Veeam start from the data side (what an agent can touch). AgentGate starts from the action side (what an agent is about to do). The "undo" idea is worth copying for reversible payment actions.

---

## 2. YC-backed companies in agent security, governance and observability

All batches and descriptions are from each company's ycombinator.com page as fetched on 18 Dec 2026. Feature claims are the companies' own.

| Company | Batch | One line (from YC page) | URL |
|---|---|---|---|
| Alter | S25 | Zero-trust identity and access control for agents; checks every tool call parameter against RBAC/ABAC; short-lived scoped credentials; full audit trail; MCP supported | [YC](https://www.ycombinator.com/companies/alter), [alterauth.com](https://alterauth.com) |
| Salus | W26 | "Guardrails to validate your agent's actions before they execute"; policies in YAML or plain English; budget and loop protection; human-in-the-loop escalation; structured block feedback so the agent can retry | [YC](https://www.ycombinator.com/companies/salus), [usesalus.ai](https://www.usesalus.ai/) |
| Agentic Fabriq | W26 | "The control plane for AI agents": per-agent identity, scoped permissions, approval workflows, user identity carried through agent actions, central audit log, instant revocation | [YC](https://www.ycombinator.com/companies/agentic-fabriq), [agenticfabriq.com](https://www.agenticfabriq.com) |
| Decawork | S26 | "Training company-specific models that approve AI actions"; routes API and MCP calls; plain-language policies saying when a human must approve; task-scoped access revoked at task end | [YC](https://www.ycombinator.com/companies/decawork), [decawork.ai](https://decawork.ai/) |
| Runtime | Spring 2026 | "The AI agent harness for payment teams": allowlists, encrypted secrets, RBAC for humans and agents, human approvals, full audit trail, self-hostable | [YC](https://www.ycombinator.com/companies/runtime), [runtm.com](https://www.runtm.com/) |
| truthsystems | S25 | Governance agent that turns firm and client policies into live guardrails on GenAI use in regulated industries | [YC](https://www.ycombinator.com/companies/truthsystems) |
| Golf | Spring 2025 | Visibility into shadow AI, control over agents and MCP; Golf Gateway; audit trails | [YC](https://www.ycombinator.com/companies/golf), [golf.dev](https://golf.dev/) |
| Metorial | Fall 2025 | MCP gateway and AI control plane: SSO, role-based MCP access, audit log of every tool call, per-team cost tracking, shadow AI blocking | [YC](https://www.ycombinator.com/companies/metorial), [metorial.com](https://metorial.com) |
| Formal | S20 | "Least privilege for agents and humans": identifies each agent and the person behind it, keeps credentials away from agents, masks data, records sessions for replay | [YC](https://www.ycombinator.com/companies/formal), [formal.ai](https://formal.ai) |
| Credal.ai | W23 | Platform to build and govern MCP servers with RBAC and GRC policy enforcement during agent actions | [YC](https://www.ycombinator.com/companies/credal-ai) |
| Unbound | S24 | AI app discovery, access policies and prompt DLP | [YC](https://www.ycombinator.com/companies/unbound) |
| Superagent | W24 | Small model (SuperagentLM) that checks inputs, outputs and tool calls for prompt injection and data leaks; reasoning logs for audit | [YC](https://www.ycombinator.com/companies/superagent) |
| Armorer Labs | Fall 2026 | "AI agent security for regulated industries": continuous attack testing, runtime enforcement, decoys | [YC](https://www.ycombinator.com/companies/armorer-labs) |
| Fabraix | S26 | Red-teaming agents for customer-facing AI | [YC](https://www.ycombinator.com/companies/fabraix) |
| CompliantLLM | W23 | Detects data leaks and prompt injection in employee use of third-party GenAI | [YC](https://www.ycombinator.com/companies/compliant-llm) |
| HumanLayer | F24 | Started as human approval for agent tool calls over Slack/SMS/email; now a coding-agent control plane; YC page lists it as acquired by Factory | [YC](https://www.ycombinator.com/companies/humanlayer) |
| Langfuse | W23 | Open-source LLM tracing and evals; acquired by ClickHouse (YC page news item, 15 Jan 2026) | [YC](https://www.ycombinator.com/companies/langfuse) |

Two signals for AgentGate. First, YC funded at least five "check the action before it runs" companies in 2025 to 2026 (Alter, Salus, Agentic Fabriq, Decawork, Runtime), so the category is real and crowded at the generic level. Second, **Runtime targets payment teams specifically**, which is the closest YC analogue to AgentGate. HumanLayer's move away from pure approval tooling suggests approvals alone are a feature, not a company.

---

## 3. Other notable players and 2025 to 2026 M&A

| Company | What they do | Latest confirmed event | Source |
|---|---|---|---|
| Protect AI | Model scanning, AI red teaming, runtime protection | Acquired by Palo Alto Networks, closed 22 Jul 2025; folded into Prisma AIRS | [PANW](https://www.paloaltonetworks.com/company/press/2025/palo-alto-networks-completes-acquisition-of-protect-ai) |
| Lakera | Lakera Guard (runtime prompt-injection defence), Lakera Red | Acquired by Check Point (announced Sep 2025; completion reported, exact date unverified; ~USD 300M reported, unverified) | [Check Point](https://www.checkpoint.com/press-releases/check-point-acquires-lakera-to-deliver-end-to-end-ai-security-for-enterprises/) |
| Prompt Security | GenAI usage security, prompt injection and leakage | SentinelOne agreed to acquire (2025; USD 250M per reports) | [SentinelOne](https://www.sentinelone.com/blog/a-new-chapter-for-ai-and-cybersecurity-sentinelone-acquires-prompt-security/), [Globes](https://en.globes.co.il/en/article-1001518079) |
| Aim Security | Employee AI use, private AI apps and agents | Acquired by Cato Networks, announced 3 Sep 2025, terms undisclosed | [Help Net Security](https://www.helpnetsecurity.com/2025/09/04/cato-networks-aim-security/) |
| Invariant Labs | MCP security research (named "tool poisoning") | Acquired by Snyk, 24 Jun 2025 | [Snyk](https://snyk.io/news/snyk-acquires-invariant-labs-to-accelerate-agentic-ai-security-innovation) |
| CalypsoAI | AI guardrails for enterprises | F5 to acquire, announced 11 Sep 2025, USD 180M | [F5](https://www.f5.com/company/news/press-releases/f5-to-acquire-calypsoai-to-bring-advanced-ai-guardrails-to-large-enterprises) |
| Robust Intelligence | Model validation and AI firewall | Acquired by Cisco, closed Sep/Oct 2024; now under Cisco AI Defense | [Cisco](https://www.cisco.com/site/us/en/products/security/ai-defense/robust-intelligence-is-part-of-cisco/index.html) |
| Zenity | Agent discovery, posture, runtime detection and inline prevention | USD 125M Series C (Aug 2026); **F5 intent to acquire, 3 Dec 2026, ~USD 700M**, close expected F5 FQ2 2027 | [F5 IR](https://investors.f5.com/news/news-details/2026/F5-to-Acquire-AI-Agent-Security-Leader-Zenity/default.aspx), [Business Wire](https://www.businesswire.com/news/home/20260803963850/en/Zenity-Raises-$125-Million-to-Secure-the-Era-of-1-Billion-AI-Agents) |
| Pillar Security | Agent testing and runtime protection | **Vanta definitive agreement, 9 Nov 2026**; price not disclosed (~USD 150M reported, unverified); Vanta plans AI Inventory and paid AI Governance in Jan 2027, runtime enforcement after | [Vanta](https://www.vanta.com/resources/vanta-acquires-pillar), [Pillar](https://www.pillar.security/blog/vanta-to-acquire-pillar-security-building-trust-in-ai-together) |
| Noma Security | AI and agent governance, AI inventory, runtime protection | USD 100M Series B (Jul 2025). Salesforce reported in talks to buy for USD 1.6B to 1.7B (CTech, 10 Dec 2026): **unconfirmed, no deal announced** | [CTech](https://www.calcalistech.com/ctechnews/article/ankmtuatz) |
| Lasso Security | GenAI and agent security; LEAP CPU-only guardrail | USD 30M round, 2 Sep 2026 | [SiliconANGLE](https://siliconangle.com/2026/09/02/lasso-security-launches-cpu-only-ai-guardrail-raises-30m/) |
| WitnessAI | AI usage control and agent security | USD 58M, Jan 2026 | [BankInfoSecurity](https://www.bankinfosecurity.com/witnessai-secures-58m-to-grow-global-ai-security-reach-a-30510) |
| Galileo | Agent observability and evals | Acquired by Cisco: announced 9 Apr 2026, closed 22 May 2026; placed in Splunk Observability | [Cisco](https://www.cisco.com/site/us/en/about/corporate-development/acquisitions/galileo/index.html) |
| Fiddler | Observability, "control plane for AI agents" | USD 30M Series C, 27 Jan 2026 | [Business Wire](https://www.businesswire.com/news/home/20260127042634/en/Fiddler-Raises-$30M-Series-C-to-Power-the-Control-Plane-for-AI-Agents) |
| Arthur | Model monitoring, open-source Arthur Engine (evals and guardrails) | Last confirmed round USD 42M Series B, Sep 2022; no 2025 to 2026 deal found | [TechCrunch](https://techcrunch.com/2022/09/27/arthur-ais-machine-learning-monitoring-gathering-steam-with-42m-investment) |
| Guardrails AI | Open-source output validation framework | USD 7.5M seed, Feb 2024; no later round found | [Yahoo Finance](https://finance.yahoo.com/news/guardrails-ai-solving-llm-reliability-170700995.html) |
| Credo AI | AI governance, risk and compliance platform; GAIA governance agent | Last confirmed USD 21M (2024); an April 2026 round is **unverified**; Visionary in Gartner's first AI Governance Platforms MQ (2026, per Credo) | [Credo AI](https://www.credo.ai/blog/accelerating-global-growth-and-innovation-in-ai-governance-with-21-million-in-new-capital), [Credo MQ page](https://www.credo.ai/recognition/gartner-magic-quadrant-ai-governance-platforms-2026) |
| Holistic AI | AI governance, risk audits | No 2026 round found; "Challenger" in the 2026 Gartner MQ per secondary sources (**unverified**) | [Kosmoy summary](https://www.kosmoy.com/resources/blog/best-ai-governance-platforms-2026/) |
| PromptArmor | Prompt-injection research and disclosures | Funding **unverified**; 2026 disclosures reported on secondary indexes only | n/a |

**Pattern.** Every large network and security vendor now owns an AI security startup (Palo Alto, Check Point, Cisco twice, F5 three times plus Zenity pending, SentinelOne, Cato, Snyk), and compliance automation is following (Vanta with Pillar). Forrester counted over USD 2B spent by eight vendors in 18 months ([Forrester](https://www.forrester.com/blogs/securing-ais-ma-feeding-frenzy-is-on)). The standalone runtime-guardrail startup is being absorbed into platforms. Gartner published its first **Magic Quadrant for AI Governance Platforms** in mid 2026; Leaders reported as IBM, ServiceNow and Truyo (secondary sources, **unverified** against Gartner).

---

## 4. Product patterns that are common now

| Pattern | What it means | Who does it (2 to 3 examples) |
|---|---|---|
| **MCP gateways / MCP security proxies** | A proxy between agent clients and MCP servers: auth, per-tool allowlists, audit, and inspection of tool manifests for poisoning. The Cloud Security Alliance recommends a gateway with manifest inspection, hash pinning of tool definitions and server allowlisting ([CSA note](https://labs.cloudsecurityalliance.org/research/csa-research-note-mcp-tool-poisoning-ai-agent-exfiltration-2/)) | [Docker MCP Gateway](https://www.docker.com/blog/docker-mcp-gateway-secure-infrastructure-for-agentic-ai/) (open source), Metorial, Golf; Snyk via Invariant Labs |
| **Agent identity and least privilege** | Each agent gets its own identity, a human owner, and short-lived task-scoped credentials | [Microsoft Entra Agent ID](https://learn.microsoft.com/en-us/entra/agent-id/what-is-microsoft-entra-agent-id) (each agent identity has a human sponsor; GA date reported as spring 2026, exact date unverified), Alter, Agentic Fabriq, Formal, Decawork. Okta for AI Agents exists but GA dates conflict across sources (**unverified**) |
| **AI inventory / AI-BOM / shadow AI discovery** | Find every model, agent, MCP server and dataset in use; export a bill of materials | [Wiz](https://www.wiz.io/academy/ai-bom-ai-bill-of-materials), [Snyk AI-BOM](https://labs.snyk.io/resources/aibom-cli-snyk/), Zenity, Securiti Agent Commander; Vanta AI Inventory from Jan 2027 |
| **Runtime guardrails** | Inline checks on prompts, retrievals, outputs and tool calls | Lakera Guard (Check Point), Prisma AIRS (Palo Alto), Lasso LEAP, Securiti LLM firewalls, Salus, Superagent |
| **Human-in-the-loop approvals** | Policy decides when a person must approve a tool call | Salus (HITL escalation), Decawork (policy says when a human approves), Runtime (human approvals for payment teams), Agentic Fabriq (approval workflows) |
| **Audit trails for EU AI Act Art 12 / Art 14** | Automatic event logs over the system's lifetime, human override and a "stop" control | Alter (logs every request, response and decision), Metorial (every tool call), Formal (session replay), Vanta + Pillar (agent activity as compliance evidence). **Tamper-evident, cryptographically verifiable logs**: only small open-source projects found, e.g. [Vouchwell](https://vouchwell.github.io/) (RFC 6962 Merkle log, inclusion and consistency proofs), plus 2026 arXiv papers. No funded vendor found doing this as a headline feature |
| **AI risk registers** | Per-system risk entries, owners, controls, reviews | Credo AI, IBM watsonx.governance, ServiceNow, OneTrust (Gartner MQ vendors, secondary sources) |
| **ISO/IEC 42001 mapping** | AI management system controls mapped to evidence | [Vanta ISO 42001](https://www.vanta.com/products/iso-42001), [Drata ISO 42001](https://drata.com/frameworks/iso-42001), Credo AI |

Shared reference frame: the **OWASP Top 10 for Agentic Applications (2026 edition)**, released 9 Dec 2025. ASI01 is Agent Goal Hijack, and it introduces the principle of "least agency" ([OWASP](https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-for-2026/)). Vendors use it as a coverage checklist the same way they used the LLM Top 10.

---

## 5. Regulation hooks that sell these products now

### EU AI Act (status 18 Dec 2026)

- **Digital Omnibus on AI = Regulation (EU) 2026/1744.** Parliament approved 16 Jun 2026, Council adopted 29 Jun 2026, signed 8 Jul 2026, published in the OJ 24 Jul 2026, in force 27 Jul 2026 ([European Parliament Legislative Train](https://www.europarl.europa.eu/legislative-train/package-digital-package/file-digital-omnibus-on-ai); [EUR-Lex](https://eur-lex.europa.eu/eli/reg/2026/1744/oj)).
- **New high-risk dates:** Annex III stand-alone systems (e.g. credit scoring) from **2 Dec 2027**; Annex I systems in regulated products from **2 Aug 2028** ([Cuatrecasas](https://www.cuatrecasas.com/en/global/intellectual-property/art/digital-omnibus-ai-has-been-published); [Gibson Dunn](https://www.gibsondunn.com/eu-ai-act-omnibus-agreement-postponed-high-risk-deadlines-and-other-key-changes/)).
- **Art 50 transparency** applies from 2 Aug 2026; generative systems on the market before that date had until **2 Dec 2026** for Art 50(2) content marking. AI literacy (Art 4) was softened to "support" literacy. SME privileges extended to small mid-caps. Member States must set up a sandbox by 2 Aug 2027 (same sources).
- **Clauses AgentGate maps to directly:** Art 12 automatic event logging over the system's lifetime ([Art 12](https://artificialintelligenceact.eu/article/12/)); Art 14(4)(d) override and 14(4)(e) a "stop" button, and 14(5) two-person verification for Annex III 1(a) systems ([Art 14](https://artificialintelligenceact.eu/article/14/)); Art 26(2) oversight assigned to named, competent people, and Art 26(6) deployers keep logs at least six months, with financial institutions keeping them under financial-services record rules ([Art 26](https://artificialintelligenceact.eu/article/26/)).
- **Caveat for a fraud-ops pitch:** Annex III 5(b) makes credit scoring high-risk but excludes "AI systems used for the purpose of detecting financial fraud" ([Annex III](https://artificialintelligenceact.eu/annex/3/)). For fraud tooling, Art 12 and Art 14 are good practice and a buyer checklist, not a legal duty. For credit or lending agents, they are a legal duty from Dec 2027.

### Colorado

- The 2024 Colorado AI Act (SB 24-205) never took effect. It was **repealed and replaced by SB 26-189**, signed 14 May 2026 ([Colorado General Assembly](https://leg.colorado.gov/bills/SB26-189)). Obligations start **1 Jan 2027** ([Mayer Brown](https://www.mayerbrown.com/en/insights/publications/2026/05/colorado-enacts-new-admt-law-replacing-colorado-ai-act)).
- Scope: automated decision-making technology that "materially influences" a consequential decision, including financial or lending services. **Fraud prevention is excluded.** Deployers must give a pre-use notice, an adverse-outcome notice within 30 days, and an offer of meaningful human review; developers and deployers keep records for at least three years. AG-only enforcement with a 60-day cure period. Impact assessments and risk programs from the 2024 law are gone (Mayer Brown).
- Reported federal litigation by xAI, with DOJ intervention, is from secondary sources only (**unverified**).

### Pakistan

- **National AI Policy 2025** approved by the federal cabinet on 30 Jul 2025: an AI Council to oversee implementation and alignment with standards on data protection, cybersecurity and ethical AI ([Dawn](https://www.dawn.com/news/1927634/federal-cabinet-approves-national-ai-policy-2025)).
- **SBP:** Deputy Governor Saleemullah said at the Bank of the Future Forum (reported 25 Nov 2026) that SBP's AI guidelines for banking are drafted and **awaiting internal approval**, with "transparency, accountability, and customer protection remaining central to automated decision-making"; fraud prevention and monitoring were named as use cases ([ProPakistani](https://propakistani.pk/2026/11/25/sbp-prepares-ai-rules-for-banks/)). One outlet says the framework is due by end of March 2027 and covers 55 regulated entities including payment service operators ([TechX](https://techx.pk/sbp-ai-banking-rules-march-2027/), **unverified**). **No SBP AI regulation or circular had been published as of 18 Dec 2026** as far as these searches show.

---

## 6. Positioning summary

The generic slot "runtime authorization for agent tool calls" now has funded YC entrants (Alter, Salus, Decawork, Agentic Fabriq) and incumbents arriving through M&A (F5 + Zenity, Vanta + Pillar, Veeam + Securiti). AgentGate should not compete as a generic gateway. Its credible angle is narrow: **payments and fraud-ops tools, Pakistani rails and regulators, and audit evidence that a third party can verify without trusting the operator**. Runtime (YC Spring 2026) shows payments-specific agent tooling is fundable, and no one found here pairs that with a verifiable log.

---

## 7. Gaps a small team could credibly fill

1. **MCP proxy mode with signed tool-manifest pinning** (pattern: MCP gateways). Run AgentGate as an MCP proxy. On first approval, hash each tool's name, description and schema and write the hash into the Merkle log. Block any call to a tool whose manifest changed until a named approver re-approves it, and scan descriptions with the existing injection detector. This is the CSA-recommended control ([CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-mcp-tool-poisoning-ai-agent-exfiltration-2/)) and it reuses what AgentGate already has (allowlist, injection scan, log).

2. **Auditor-verifiable evidence pack** (pattern: audit trails, ISO 42001 mapping). Export a bundle per period: decisions, signed tree heads, inclusion proofs, and an offline verifier script. Map each record to EU AI Act Art 12 / Art 14(4) / Art 26(6), ISO 42001 controls, Colorado SB 26-189 records, and the three SBP themes (transparency, accountability, customer protection). Vanta + Pillar sell "agent activity as compliance evidence", but only small open-source projects such as Vouchwell offer proofs a third party can check. This is AgentGate's sharpest point of difference.

3. **Task-scoped capabilities bound to a human sponsor** (pattern: agent identity and least privilege). Add a sponsor field to each agent contract (Entra Agent ID uses the same idea), and issue short-lived, task-scoped grants (one refund up to PKR X for transaction Y, expires in 10 minutes) instead of standing per-agent budgets. Log the delegation chain (customer or analyst, then agent, then tool). This matches Alter and Decawork, in a payments vocabulary.

4. **Maker-checker approvals and a kill switch** (pattern: HITL approvals, Art 14). Require two distinct approvers above a severity threshold (as in Art 14(5) and the maker-checker rule Pakistani banks already use), with approver context, an SLA timeout that fails closed, and a per-agent "stop" control that revokes all grants at once (Art 14(4)(e)). When AgentGate blocks a call, return structured reasons so the agent can retry within policy (Salus reports this recovers many blocked actions). For reversible actions, record a compensating action (refund reversal, unhold) so an operator can undo, as in Securiti's Agent Commander.

5. **Agent and tool inventory from gateway traffic** (pattern: AI inventory / AI-BOM). Because every call passes through AgentGate, it can list every agent, model, tool and MCP server seen, flag tools that no contract covers (shadow tools), and export the list as an AI-BOM. This is a low-cost way into the "AI inventory" checkbox that Vanta, Zenity and Securiti all lead with, and it feeds the risk register.

Recommended order for a student MVP: 1 and 2 first (they reuse the existing log and detector and give the clearest demo), then 4, then 3 and 5.
