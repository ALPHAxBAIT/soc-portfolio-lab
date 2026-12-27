"use client";

import React, { useState } from "react";
import {
  Shield,
  Terminal,
  FileText,
  FolderGit2,
  BookOpen,
  Play,
  Copy,
  Check,
  Award,
  Cpu,
  Lock,
  Search,
  Binary,
  RefreshCw,
  ExternalLink,
} from "lucide-react";

type TabKey = "lab" | "cv" | "projects" | "docs";
type ScannerTool = "phishing" | "vuln" | "crypto";

const PHISHING_PRESETS = {
  spearphish: {
    label: "Preset 01 · O365 Punycode Lure",
    mode: "email" as const,
    content: `From: "Microsoft 365 Security" <alert@micr0soft-auth.com>
Reply-To: harvest-ops@xn--mcrosoft-9za.xyz
Return-Path: <bounce@xn--mcrosoft-9za.xyz>
Authentication-Results: spf=fail (sender IP is 185.220.101.44) dkim=fail dmarc=fail
Subject: URGENT ACTION REQUIRED: Unusual sign-in detected — MFA reset in 24 hours

Dear User,
We detected an unauthorized sign-in attempt on your Adamson University account.
Your mailbox will be suspended within 24 hours unless you confirm your identity immediately:
https://xn--mcrosoft-9za.xyz/auth/session-verify?uid=99281

IT Helpdesk Security Team`,
  },
  smishing: {
    label: "Preset 02 · IP-Literal URL",
    mode: "url" as const,
    content: "http://198.51.100.42:8080/login/sso-token-refresh.php?redirect=portal.adu.edu.ph",
  },
  benign: {
    label: "Preset 03 · Clean GitHub Alert",
    mode: "email" as const,
    content: `From: GitHub <noreply@github.com>
Reply-To: noreply@github.com
Return-Path: <noreply@github.com>
Authentication-Results: spf=pass dkim=pass dmarc=pass
Subject: [GitHub] A new SSH key was added to your account

Hi peejaymanuel,
A new SSH public key (SHA256:9xK2mP...) was added to your GitHub account.
If you authorized this change, no further action is needed.
https://github.com/settings/keys`,
  },
};

const VULN_PRESETS = {
  pypi: {
    label: "Preset 01 · Vulnerable requirements.txt",
    mode: "dependencies" as const,
    ecosystem: "PyPI" as const,
    content: `flask==2.0.1
urllib3==1.26.4
pyyaml==5.3.1
requests==2.25.0`,
  },
  dockerfile: {
    label: "Preset 02 · Insecure Dockerfile",
    mode: "dockerfile" as const,
    ecosystem: "PyPI" as const,
    content: `FROM python:latest
USER root
ENV DB_PASSWORD=ProdSecretPassword12345
RUN curl -sSL https://example.com/install.sh | bash
# Legacy checksum verification using MD5
CMD ["python", "app.py"]`,
  },
};

const CERTIFICATIONS = [
  { title: "IT Specialist: Networking", issuer: "Certiport (Pearson VUE)", date: "May 2026", id: "w9A5J-FaGm", category: "Security & Infra" },
  { title: "IT Specialist: Databases", issuer: "Certiport (Pearson VUE)", date: "May 2025", id: "moV4-Dwzr", category: "Security & Infra" },
  { title: "Cybersecurity Foundations for Risk Management", issuer: "Kennesaw State University", date: "Jul 2026", id: "EYBLZR4PEIKZ", category: "Security & Infra" },
  { title: "IT Risk Assessment Practices", issuer: "Packt", date: "Jul 2026", id: "AA15E01MXWHY", category: "Security & Infra" },
  { title: "Testing and Debugging in .NET Core Applications", issuer: "EDUCBA", date: "Jul 2026", id: "8C9AOI3LCDF7", category: "Security & Infra" },
  { title: "Foundations of Project Management", issuer: "Google", date: "Jun 2026", id: "TLII2OP3QQ1Y", category: "Agile & Jira Ops" },
  { title: "Master Agile Scrum – Basics to Advanced with Jira", issuer: "Packt", date: "Jul 2026", id: "VAW9CJ66RKBI", category: "Agile & Jira Ops" },
  { title: "Applied Scrum for Agile Project Management", issuer: "Univ. of Maryland", date: "Jul 2026", id: "74E5G4YIN96W", category: "Agile & Jira Ops" },
  { title: "Business Analysis Mastery", issuer: "Starweaver", date: "Jul 2026", id: "6467QLIASG1E", category: "Agile & Jira Ops" },
  { title: "Business Analysis & CAPM Exam Preparation", issuer: "Packt", date: "Jul 2026", id: "E15IOCWUCOOV", category: "Agile & Jira Ops" },
  { title: "Managing IT Project Scope, Schedule & Resources", issuer: "Packt", date: "Jul 2026", id: "NRP3TURGEO5J", category: "Agile & Jira Ops" },
  { title: "Foundations of IT Project Management", issuer: "Packt", date: "Jul 2026", id: "0RY1UJZEXPK1", category: "Agile & Jira Ops" },
  { title: "Project Execution and Control", issuer: "Johns Hopkins University", date: "Jul 2026", id: "ELKP9S7X0AQ5", category: "Agile & Jira Ops" },
  { title: "Project Initiation and Planning", issuer: "UIUC", date: "Jul 2026", id: "W2DK9JRCXNP0", category: "Agile & Jira Ops" },
  { title: "Project Management Methodologies", issuer: "Packt", date: "Jul 2026", id: "MXHA5AZ9RN38", category: "Agile & Jira Ops" },
  { title: "Project Management: The Basics for Success", issuer: "UC Irvine", date: "Jun 2026", id: "X8GLO80IUHF9", category: "Agile & Jira Ops" },
];

const PROJECTS = [
  {
    code: "PRJ-01",
    title: "Samsara-Flux — Mahoraga & Dabora Self-Learning Cyber Defense",
    stack: ["Python", "FastAPI", "NumPy", "SQLite", "Next.js", "Hugging Face", "Vercel"],
    summary:
      "Split-cloud self-learning cyber defense platform pairing the Mahoraga Engine (0/8 to 8/8 threat-category Adaptation Wheel synthesizing SQLite hot-patch rules from invariant tokens and feature centroids) with the Dabora Engine (160-dim structural + n-gram Episodic Threat Memory, cosine similarity search, and an asyncio replay worker retraining an online L2-regularized classifier) and a continuous log collector daemon.",
    repoUrl: "https://github.com/ALPHAxBAIT/samsara-flux",
    liveUrl: "https://samsara-flux-web-5saykl0hn-alpha-x-bait.vercel.app", 
  },
  {
    code: "PRJ-02",
    title: "Hybrid AI Phishing & IOC Triage Engine",
    stack: ["Python", "FastAPI", "dnspython", "URLhaus", "Gemini 2.5 Flash"],
    summary:
      "Three-stage SOC triage pipeline combining RFC email header verification (SPF/DKIM/DMARC), IDN punycode detection, live URLhaus feed enrichment, IOC defanging, and MITRE ATT&CK mapping.",
    repoUrl: "https://github.com/ALPHAxBAIT/soc-portfolio-lab",
    labTool: "phishing" as const,
  },
  {
    code: "PRJ-03",
    title: "AI Dependency & IaC Vulnerability Scanner",
    stack: ["Python", "OSV.dev API", "Static Policy Rules", "Gemini 2.5 Flash"],
    summary:
      "Batch CVE scanner querying OSV.dev across PyPI/npm lockfiles alongside Dockerfile least-privilege and hardcoded-secret static checks, generating prioritized patch commands.",
    repoUrl: "https://github.com/ALPHAxBAIT/soc-portfolio-lab",
    labTool: "vuln" as const,
  },
  {
    code: "PRJ-04",
    title: "Cryptographic Protocols & Error-Correcting Architecture",
    stack: ["AES-256-GCM", "Curve25519", "TLS 1.3 / IPsec", "HMAC-SHA256", "Hamming(7,4)"],
    summary:
      "Interactive cryptographic integrity and coding-theory architecture implementing Hamming(7,4) syndrome error correction, HMAC-SHA256 tamper verification, and modern cipher-suite analysis.",
    //repoUrl: "https://github.com/ALPHAxBAIT/soc-portfolio-lab",
    labTool: "crypto" as const,
  },
  {
    code: "PRJ-05",
    title: "DALUMAT Multi-Pipeline Information Retrieval Engine",
    stack: ["Python", "Flask", "TF-IDF", "BM25", "S-BERT"],
    summary:
      "Benchmarked lexical, probabilistic, and semantic retrieval models across 22,000+ records with automated Precision, Recall, F1, MRR, NDCG, and latency telemetry logging.",
  },
  {
    code: "PRJ-06",
    title: "Role-Based F&B POS & Inventory Management Platform",
    stack: ["PHP", "MySQL", "JavaScript", "Tailwind CSS", "RBAC Auth"],
    summary:
      "Full-stack transactional web platform enforcing separated Admin and Staff privilege tiers, session controls, input sanitization, and audit-ready sales/inventory reporting.",
  },
];

export default function PortfolioPage() {
  const [activeTab, setActiveTab] = useState<TabKey>("lab");
  const [activeTool, setActiveTool] = useState<ScannerTool>("phishing");

  // Phishing scanner state
  const [phishMode, setPhishMode] = useState<"email" | "url" | "sms">("email");
  const [phishInput, setPhishInput] = useState(PHISHING_PRESETS.spearphish.content);
  const [phishLoading, setPhishLoading] = useState(false);
  const [phishResult, setPhishResult] = useState<any>(null);
  const [phishError, setPhishError] = useState("");

  // Vuln scanner state
  const [vulnMode, setVulnMode] = useState<"dependencies" | "dockerfile">("dependencies");
  const [vulnEco, setVulnEco] = useState<"PyPI" | "npm">("PyPI");
  const [vulnInput, setVulnInput] = useState(VULN_PRESETS.pypi.content);
  const [vulnLoading, setVulnLoading] = useState(false);
  const [vulnResult, setVulnResult] = useState<any>(null);
  const [vulnError, setVulnError] = useState("");
  const [copiedCmd, setCopiedCmd] = useState(false);

  // Crypto & ECC Lab state
  const [dataBits, setDataBits] = useState("1011");
  const [flipIndex, setFlipIndex] = useState<number>(3);
  const [cryptoMsg, setCryptoMsg] = useState(
    "SOC-ALERT-2026: Isolated host 10.24.18.9 after anomalous outbound TLS beacon."
  );
  const [tamperedMsg, setTamperedMsg] = useState(
    "SOC-ALERT-2026: Isolated host 10.24.18.9 after anomalous outbound TLS beacon."
  );
  const [cryptoLoading, setCryptoLoading] = useState(false);
  const [cryptoResult, setCryptoResult] = useState<any>(null);
  const [cryptoError, setCryptoError] = useState("");

  // Cert filter
  const [certFilter, setCertFilter] = useState<string>("All");

  async function runPhishingScan() {
    setPhishLoading(true);
    setPhishError("");
    try {
      const res = await fetch("/api/scan/phishing", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mode: phishMode, content: phishInput }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Scan failed");
      setPhishResult(data);
    } catch (err: any) {
      setPhishError(err.message || "Unable to reach FastAPI backend.");
    } finally {
      setPhishLoading(false);
    }
  }

  async function runVulnScan() {
    setVulnLoading(true);
    setVulnError("");
    try {
      const res = await fetch("/api/scan/vuln", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mode: vulnMode, ecosystem: vulnEco, content: vulnInput }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Audit failed");
      setVulnResult(data);
    } catch (err: any) {
      setVulnError(err.message || "Unable to reach FastAPI backend.");
    } finally {
      setVulnLoading(false);
    }
  }

  async function runCryptoLab(overrideFlip?: number, overrideTamper?: string) {
    const bitToFlip = overrideFlip !== undefined ? overrideFlip : flipIndex;
    const msgToVerify = overrideTamper !== undefined ? overrideTamper : tamperedMsg;
    if (overrideFlip !== undefined) setFlipIndex(overrideFlip);
    if (overrideTamper !== undefined) setTamperedMsg(overrideTamper);

    setCryptoLoading(true);
    setCryptoError("");
    try {
      const res = await fetch("/api/lab/crypto-ecc", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          data_bits: dataBits,
          flip_bit_index: bitToFlip,
          message: cryptoMsg,
          tampered_message: msgToVerify,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Crypto simulation failed");
      setCryptoResult(data);
    } catch (err: any) {
      setCryptoError(err.message || "Unable to reach FastAPI backend.");
    } finally {
      setCryptoLoading(false);
    }
  }

  function copyPatch(cmd: string) {
    navigator.clipboard.writeText(cmd);
    setCopiedCmd(true);
    setTimeout(() => setCopiedCmd(false), 1800);
  }

  const filteredCerts =
    certFilter === "All" ? CERTIFICATIONS : CERTIFICATIONS.filter((c) => c.category === certFilter);

  return (
    <div className="min-h-screen flex flex-col">
      {/* Minimalist Top Header */}
      <header className="sticky top-0 z-30 bg-white/95 backdrop-blur border-b border-zinc-200">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="w-8 h-8 bg-obsidian text-white flex items-center justify-center font-mono text-xs font-bold border-b-2 border-cobalt-600">
              PJ
            </div>
            <div>
              <span className="font-semibold tracking-tight text-sm text-obsidian block leading-none">
                PEE JAY MYLES MANUEL
              </span>
              <span className="font-mono text-[11px] text-zinc-500 tracking-wider uppercase">
                SOC Analyst · Blue Team Lab
              </span>
            </div>
          </div>

          <nav className="flex items-center gap-1 sm:gap-2">
            {[
              { key: "lab", label: "01 / SOC Lab", icon: Terminal },
              { key: "cv", label: "02 / CV & Certs", icon: FileText },
              { key: "projects", label: "03 / Projects", icon: FolderGit2 },
              { key: "docs", label: "04 / Docs", icon: BookOpen },
            ].map(({ key, label, icon: Icon }) => {
              const active = activeTab === key;
              return (
                <button
                  key={key}
                  onClick={() => setActiveTab(key as TabKey)}
                  className={`px-3 py-1.5 text-xs font-mono transition-colors flex items-center gap-1.5 border ${
                    active
                      ? "bg-obsidian text-white border-obsidian"
                      : "bg-white text-zinc-600 border-transparent hover:border-zinc-300 hover:text-obsidian"
                  }`}
                >
                  <Icon className={`w-3.5 h-3.5 ${active ? "text-cobalt-500" : "text-zinc-400"}`} />
                  <span className="hidden sm:inline">{label}</span>
                  <span className="sm:hidden">{label.split(" / ")[1]}</span>
                </button>
              );
            })}
          </nav>
        </div>
      </header>

      {/* Main Content Container */}
      <main className="flex-1 max-w-6xl w-full mx-auto px-4 sm:px-6 py-8">
        {/* =============================================================== */}
        {/* TAB 01: LIVE SOC LAB (PHISHING + VULN + CRYPTO & ECC)           */}
        {/* =============================================================== */}
        {activeTab === "lab" && (
          <div className="space-y-6">
            {/* Hero Strip */}
            <div className="border border-zinc-200 bg-zinc-50/70 p-6 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
              <div>
                <div className="inline-flex items-center gap-2 px-2 py-0.5 bg-cobalt-50 border border-cobalt-600/30 text-cobalt-700 font-mono text-[11px] mb-2">
                  <span className="w-1.5 h-1.5 bg-cobalt-600 rounded-full" />
                  LIVE DEFENSIVE SECURITY WORKBENCH
                </div>
                <h1 className="text-xl sm:text-2xl font-semibold tracking-tight text-obsidian">
                  AI Triage, Vulnerability & Cryptographic Architecture Lab
                </h1>
                <p className="text-sm text-zinc-600 mt-1 max-w-2xl">
                  Interactive security modules combining RFC header forensics, OSV.dev & URLhaus threat intelligence, Hamming(7,4) error correction, and HMAC-SHA256 integrity verification.
                </p>
              </div>

              {/* 3-Tool Selector Switch */}
              <div className="flex flex-wrap border border-zinc-300 bg-white self-start">
                <button
                  onClick={() => setActiveTool("phishing")}
                  className={`px-3.5 py-2.5 text-xs font-mono uppercase tracking-wider transition-colors ${
                    activeTool === "phishing"
                      ? "bg-cobalt-600 text-white font-semibold"
                      : "text-zinc-600 hover:bg-zinc-100"
                  }`}
                >
                  Phishing
                </button>
                <button
                  onClick={() => setActiveTool("vuln")}
                  className={`px-3.5 py-2.5 text-xs font-mono uppercase tracking-wider transition-colors border-l border-zinc-300 ${
                    activeTool === "vuln"
                      ? "bg-cobalt-600 text-white font-semibold"
                      : "text-zinc-600 hover:bg-zinc-100"
                  }`}
                >
                  Vuln Scan
                </button>
                <button
                  onClick={() => setActiveTool("crypto")}
                  className={`px-3.5 py-2.5 text-xs font-mono uppercase tracking-wider transition-colors border-l border-zinc-300 ${
                    activeTool === "crypto"
                      ? "bg-cobalt-600 text-white font-semibold"
                      : "text-zinc-600 hover:bg-zinc-100"
                  }`}
                >
                  Crypto & ECC
                </button>
              </div>
            </div>

            {/* TOOL 01: PHISHING SCANNER */}
            {activeTool === "phishing" && (
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
                <div className="lg:col-span-5 border border-zinc-200 bg-white p-5 space-y-4">
                  <div className="flex items-center justify-between border-b border-zinc-200 pb-3">
                    <span className="font-mono text-xs font-semibold uppercase tracking-wider text-obsidian">
                      Artifact Input
                    </span>
                    <div className="flex gap-1">
                      {(["email", "url", "sms"] as const).map((m) => (
                        <button
                          key={m}
                          onClick={() => setPhishMode(m)}
                          className={`px-2.5 py-1 text-[11px] font-mono uppercase border ${
                            phishMode === m
                              ? "bg-obsidian text-white border-obsidian"
                              : "bg-zinc-50 text-zinc-600 border-zinc-200 hover:border-zinc-400"
                          }`}
                        >
                          {m}
                        </button>
                      ))}
                    </div>
                  </div>

                  <div className="space-y-1.5">
                    <span className="text-[11px] font-mono text-zinc-500 uppercase">Load SOC Sample:</span>
                    <div className="flex flex-wrap gap-1.5">
                      {Object.values(PHISHING_PRESETS).map((preset) => (
                        <button
                          key={preset.label}
                          onClick={() => {
                            setPhishMode(preset.mode);
                            setPhishInput(preset.content);
                          }}
                          className="text-[11px] font-mono px-2 py-1 bg-zinc-50 border border-zinc-200 hover:border-cobalt-600 hover:text-cobalt-700 transition-colors"
                        >
                          {preset.label}
                        </button>
                      ))}
                    </div>
                  </div>

                  <textarea
                    value={phishInput}
                    onChange={(e) => setPhishInput(e.target.value)}
                    rows={12}
                    placeholder="Paste raw email with headers (From, Reply-To, Authentication-Results), suspicious URL, or SMS text..."
                    className="w-full font-mono text-xs p-3 bg-zinc-50 border border-zinc-300 focus:border-cobalt-600 focus:bg-white focus:outline-none leading-relaxed"
                  />

                  <button
                    onClick={runPhishingScan}
                    disabled={phishLoading || !phishInput.trim()}
                    className="w-full py-2.5 px-4 bg-cobalt-600 hover:bg-cobalt-700 disabled:bg-zinc-300 text-white font-mono text-xs uppercase tracking-wider font-semibold flex items-center justify-center gap-2 transition-colors"
                  >
                    <Play className="w-3.5 h-3.5" />
                    {phishLoading ? "Running Header & Intel Triage..." : "Execute Phishing Triage"}
                  </button>

                  {phishError && (
                    <div className="p-3 bg-zinc-100 border-l-2 border-obsidian text-xs font-mono text-obsidian">
                      {phishError}
                    </div>
                  )}
                </div>

                <div className="lg:col-span-7 border border-zinc-200 bg-white p-5">
                  {!phishResult ? (
                    <div className="h-full min-h-[360px] flex flex-col items-center justify-center text-center p-6 border border-dashed border-zinc-200 bg-zinc-50/50">
                      <Shield className="w-8 h-8 text-cobalt-600 mb-3" />
                      <p className="font-mono text-xs uppercase tracking-wider text-obsidian font-semibold">
                        Awaiting Artifact Submission
                      </p>
                      <p className="text-xs text-zinc-500 max-w-sm mt-1">
                        Select a preset or paste an email/URL on the left to inspect SPF/DKIM mismatches, punycode domains, defanged IOCs, and MITRE ATT&CK classifications.
                      </p>
                    </div>
                  ) : (
                    <div className="space-y-5">
                      <div className="flex flex-wrap items-center justify-between gap-3 p-4 bg-obsidian text-white border-l-4 border-cobalt-600">
                        <div>
                          <span className="text-[11px] font-mono text-zinc-400 uppercase block">Triage Verdict</span>
                          <span className="text-lg font-mono font-bold tracking-wider">{phishResult.verdict}</span>
                        </div>
                        <div className="text-right">
                          <span className="text-[11px] font-mono text-zinc-400 uppercase block">Risk Score</span>
                          <span className="text-lg font-mono font-bold text-cobalt-500">
                            {phishResult.risk_score} / 100
                          </span>
                        </div>
                      </div>

                      <p className="text-sm text-zinc-700 leading-relaxed">{phishResult.summary}</p>

                      <div>
                        <h3 className="text-[11px] font-mono uppercase tracking-wider text-zinc-500 mb-2">
                          MITRE ATT&CK Mapping
                        </h3>
                        <div className="flex flex-wrap gap-1.5">
                          {phishResult.mitre_techniques?.map((t: string) => (
                            <span
                              key={t}
                              className="px-2.5 py-1 bg-cobalt-50 border border-cobalt-600/30 text-cobalt-700 font-mono text-xs"
                            >
                              {t}
                            </span>
                          ))}
                        </div>
                      </div>

                      <div>
                        <h3 className="text-[11px] font-mono uppercase tracking-wider text-zinc-500 mb-2">
                          Technical Signals & Forensics
                        </h3>
                        <ul className="space-y-1.5 border border-zinc-200 bg-zinc-50 p-3">
                          {phishResult.reasoning?.map((r: string, i: number) => (
                            <li key={i} className="text-xs text-zinc-800 flex items-start gap-2">
                              <span className="font-mono text-cobalt-600 font-bold">0{i + 1}</span>
                              <span>{r}</span>
                            </li>
                          ))}
                        </ul>
                      </div>

                      {phishResult.iocs?.length > 0 && (
                        <div>
                          <h3 className="text-[11px] font-mono uppercase tracking-wider text-zinc-500 mb-2">
                            Extracted & Defanged IOCs
                          </h3>
                          <div className="border border-zinc-200 divide-y divide-zinc-200">
                            {phishResult.iocs.map((ioc: any, idx: number) => (
                              <div key={idx} className="px-3 py-2 flex items-center justify-between text-xs font-mono">
                                <span className="text-zinc-500">{ioc.type}</span>
                                <span className="text-obsidian font-medium break-all">{ioc.value}</span>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}

                      <div>
                        <h3 className="text-[11px] font-mono uppercase tracking-wider text-zinc-500 mb-2">
                          SOC Tier-1 Containment Playbook
                        </h3>
                        <ol className="space-y-1 text-xs text-zinc-700 list-decimal list-inside">
                          {phishResult.playbook_actions?.map((step: string, i: number) => (
                            <li key={i}>{step}</li>
                          ))}
                        </ol>
                      </div>

                      <div className="pt-2 border-t border-zinc-200 flex justify-between text-[11px] font-mono text-zinc-500">
                        <span>{phishResult.telemetry?.engine}</span>
                        <span>{phishResult.telemetry?.latency_ms} ms</span>
                      </div>
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* TOOL 02: VULNERABILITY SCANNER */}
            {activeTool === "vuln" && (
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
                <div className="lg:col-span-5 border border-zinc-200 bg-white p-5 space-y-4">
                  <div className="flex items-center justify-between border-b border-zinc-200 pb-3">
                    <span className="font-mono text-xs font-semibold uppercase tracking-wider text-obsidian">
                      Manifest / Config Input
                    </span>
                    <div className="flex gap-1">
                      {(["dependencies", "dockerfile"] as const).map((m) => (
                        <button
                          key={m}
                          onClick={() => setVulnMode(m)}
                          className={`px-2.5 py-1 text-[11px] font-mono uppercase border ${
                            vulnMode === m
                              ? "bg-obsidian text-white border-obsidian"
                              : "bg-zinc-50 text-zinc-600 border-zinc-200 hover:border-zinc-400"
                          }`}
                        >
                          {m === "dependencies" ? "Lockfile" : "Dockerfile"}
                        </button>
                      ))}
                    </div>
                  </div>

                  {vulnMode === "dependencies" && (
                    <div className="flex items-center gap-2">
                      <span className="text-[11px] font-mono text-zinc-500">ECOSYSTEM:</span>
                      {(["PyPI", "npm"] as const).map((eco) => (
                        <button
                          key={eco}
                          onClick={() => setVulnEco(eco)}
                          className={`px-2.5 py-0.5 text-xs font-mono border ${
                            vulnEco === eco
                              ? "border-cobalt-600 bg-cobalt-50 text-cobalt-700 font-semibold"
                              : "border-zinc-200 text-zinc-600"
                          }`}
                        >
                          {eco}
                        </button>
                      ))}
                    </div>
                  )}

                  <div className="space-y-1.5">
                    <span className="text-[11px] font-mono text-zinc-500 uppercase">Load Vulnerable Sample:</span>
                    <div className="flex flex-wrap gap-1.5">
                      {Object.values(VULN_PRESETS).map((preset) => (
                        <button
                          key={preset.label}
                          onClick={() => {
                            setVulnMode(preset.mode);
                            setVulnEco(preset.ecosystem);
                            setVulnInput(preset.content);
                          }}
                          className="text-[11px] font-mono px-2 py-1 bg-zinc-50 border border-zinc-200 hover:border-cobalt-600 hover:text-cobalt-700 transition-colors"
                        >
                          {preset.label}
                        </button>
                      ))}
                    </div>
                  </div>

                  <textarea
                    value={vulnInput}
                    onChange={(e) => setVulnInput(e.target.value)}
                    rows={11}
                    placeholder="Paste requirements.txt, package.json, or Dockerfile..."
                    className="w-full font-mono text-xs p-3 bg-zinc-50 border border-zinc-300 focus:border-cobalt-600 focus:bg-white focus:outline-none leading-relaxed"
                  />

                  <button
                    onClick={runVulnScan}
                    disabled={vulnLoading || !vulnInput.trim()}
                    className="w-full py-2.5 px-4 bg-cobalt-600 hover:bg-cobalt-700 disabled:bg-zinc-300 text-white font-mono text-xs uppercase tracking-wider font-semibold flex items-center justify-center gap-2 transition-colors"
                  >
                    <Search className="w-3.5 h-3.5" />
                    {vulnLoading ? "Querying OSV.dev & Auditing..." : "Run Vulnerability Audit"}
                  </button>

                  {vulnError && (
                    <div className="p-3 bg-zinc-100 border-l-2 border-obsidian text-xs font-mono text-obsidian">
                      {vulnError}
                    </div>
                  )}
                </div>

                <div className="lg:col-span-7 border border-zinc-200 bg-white p-5">
                  {!vulnResult ? (
                    <div className="h-full min-h-[360px] flex flex-col items-center justify-center text-center p-6 border border-dashed border-zinc-200 bg-zinc-50/50">
                      <Lock className="w-8 h-8 text-cobalt-600 mb-3" />
                      <p className="font-mono text-xs uppercase tracking-wider text-obsidian font-semibold">
                        Ready for CVE & Policy Inspection
                      </p>
                      <p className="text-xs text-zinc-500 max-w-sm mt-1">
                        Queries OSV.dev in batch for real CVEs and fixed versions, or audits Dockerfiles for root privileges, weak crypto, and exposed secrets.
                      </p>
                    </div>
                  ) : (
                    <div className="space-y-5">
                      <div className="grid grid-cols-3 border border-zinc-200 bg-zinc-50 divide-x divide-zinc-200">
                        <div className="p-3">
                          <span className="text-[10px] font-mono uppercase text-zinc-500 block">Items Scanned</span>
                          <span className="text-lg font-mono font-bold text-obsidian">{vulnResult.scanned_count}</span>
                        </div>
                        <div className="p-3">
                          <span className="text-[10px] font-mono uppercase text-zinc-500 block">Findings</span>
                          <span className="text-lg font-mono font-bold text-cobalt-600">{vulnResult.finding_count}</span>
                        </div>
                        <div className="p-3">
                          <span className="text-[10px] font-mono uppercase text-zinc-500 block">Exposure Score</span>
                          <span className="text-lg font-mono font-bold text-obsidian">{vulnResult.risk_score}/100</span>
                        </div>
                      </div>

                      <p className="text-sm text-zinc-700">{vulnResult.executive_summary}</p>

                      <div className="space-y-2.5">
                        {vulnResult.findings?.map((f: any, idx: number) => {
                          const isHigh = f.severity === "CRITICAL" || f.severity === "HIGH";
                          return (
                            <div key={idx} className="border border-zinc-200 p-3.5 space-y-1.5">
                              <div className="flex items-center justify-between gap-2">
                                <div className="flex items-center gap-2">
                                  <span
                                    className={`px-2 py-0.5 text-[10px] font-mono font-bold uppercase ${
                                      isHigh
                                        ? "bg-obsidian text-white border-l-2 border-cobalt-600"
                                        : "bg-zinc-200 text-zinc-800"
                                    }`}
                                  >
                                    {f.severity}
                                  </span>
                                  <span className="font-mono text-xs font-semibold text-obsidian">
                                    {f.package} ({f.installed_version})
                                  </span>
                                </div>
                                <span className="font-mono text-xs text-cobalt-700 font-medium">{f.vuln_id}</span>
                              </div>
                              <p className="text-xs text-zinc-600">{f.summary}</p>
                              <div className="text-[11px] font-mono text-zinc-800 bg-zinc-50 px-2.5 py-1 border border-zinc-200">
                                Remediation Target: <span className="text-cobalt-700 font-semibold">{f.fixed_version}</span>
                              </div>
                            </div>
                          );
                        })}
                      </div>

                      <div>
                        <div className="flex items-center justify-between mb-1.5">
                          <span className="text-[11px] font-mono uppercase tracking-wider text-zinc-500">
                            Generated Patch Command
                          </span>
                          <button
                            onClick={() => copyPatch(vulnResult.patch_command)}
                            className="inline-flex items-center gap-1 text-[11px] font-mono text-cobalt-600 hover:text-cobalt-700"
                          >
                            {copiedCmd ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                            {copiedCmd ? "Copied" : "Copy"}
                          </button>
                        </div>
                        <pre className="p-3 bg-obsidian text-zinc-100 font-mono text-xs overflow-x-auto border-l-4 border-cobalt-600">
                          {vulnResult.patch_command}
                        </pre>
                      </div>

                      <div className="pt-2 border-t border-zinc-200 flex justify-between text-[11px] font-mono text-zinc-500">
                        <span>{vulnResult.telemetry?.source}</span>
                        <span>{vulnResult.telemetry?.latency_ms} ms</span>
                      </div>
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* TOOL 03: CRYPTOGRAPHIC PROTOCOLS & ERROR-CORRECTING ARCHITECTURE */}
            {activeTool === "crypto" && (
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
                {/* Left Control Panel */}
                <div className="lg:col-span-5 border border-zinc-200 bg-white p-5 space-y-5">
                  <div className="border-b border-zinc-200 pb-3">
                    <span className="font-mono text-xs font-semibold uppercase tracking-wider text-obsidian block">
                      Module A · Hamming(7,4) Bit-Flip Simulator
                    </span>
                    <span className="text-xs text-zinc-500">
                      Select a 4-bit payload and inject single-bit channel noise to verify syndrome decoding.
                    </span>
                  </div>

                  {/* 4-Bit Payload Selector */}
                  <div className="space-y-1.5">
                    <span className="text-[11px] font-mono text-zinc-500 uppercase">4-Bit Data Nibble (d1 d2 d3 d4):</span>
                    <div className="flex flex-wrap gap-1.5">
                      {["1011", "0110", "1101", "1001"].map((bits) => (
                        <button
                          key={bits}
                          onClick={() => setDataBits(bits)}
                          className={`px-3 py-1.5 font-mono text-xs border ${
                            dataBits === bits
                              ? "bg-obsidian text-white border-obsidian"
                              : "bg-zinc-50 text-zinc-700 border-zinc-200 hover:border-cobalt-600"
                          }`}
                        >
                          {bits}
                        </button>
                      ))}
                    </div>
                  </div>

                  {/* Bit-Flip Position Selector */}
                  <div className="space-y-1.5">
                    <span className="text-[11px] font-mono text-zinc-500 uppercase">
                      Inject Noise at Codeword Bit Position (0 = Clean):
                    </span>
                    <div className="grid grid-cols-8 gap-1">
                      {[0, 1, 2, 3, 4, 5, 6, 7].map((pos) => (
                        <button
                          key={pos}
                          onClick={() => setFlipIndex(pos)}
                          className={`py-1.5 font-mono text-xs border ${
                            flipIndex === pos
                              ? "bg-cobalt-600 text-white border-cobalt-600 font-bold"
                              : "bg-zinc-50 text-zinc-700 border-zinc-200 hover:border-zinc-400"
                          }`}
                        >
                          {pos === 0 ? "OK" : `B${pos}`}
                        </button>
                      ))}
                    </div>
                  </div>

                  {/* Module B: HMAC-SHA256 Integrity Check */}
                  <div className="border-t border-zinc-200 pt-4 space-y-2">
                    <span className="font-mono text-xs font-semibold uppercase tracking-wider text-obsidian block">
                      Module B · HMAC-SHA256 Log Integrity
                    </span>
                    <label className="text-[11px] font-mono text-zinc-500 uppercase block">
                      Authenticated Telemetry Payload:
                    </label>
                    <textarea
                      value={cryptoMsg}
                      onChange={(e) => {
                        setCryptoMsg(e.target.value);
                        setTamperedMsg(e.target.value);
                      }}
                      rows={2}
                      className="w-full font-mono text-xs p-2.5 bg-zinc-50 border border-zinc-300 focus:border-cobalt-600 focus:bg-white focus:outline-none"
                    />

                    <div className="flex items-center justify-between pt-1">
                      <span className="text-[11px] font-mono text-zinc-500 uppercase">Received Wire Payload:</span>
                      <button
                        type="button"
                        onClick={() =>
                          runCryptoLab(
                            undefined,
                            tamperedMsg === cryptoMsg
                              ? cryptoMsg.replace("10.24.18.9", "10.24.18.8")
                              : cryptoMsg
                          )
                        }
                        className="inline-flex items-center gap-1 text-[11px] font-mono text-cobalt-600 hover:text-cobalt-700"
                      >
                        <RefreshCw className="w-3 h-3" />
                        {tamperedMsg === cryptoMsg ? "Simulate 1-Bit Tamper" : "Restore Original"}
                      </button>
                    </div>
                    <textarea
                      value={tamperedMsg}
                      onChange={(e) => setTamperedMsg(e.target.value)}
                      rows={2}
                      className="w-full font-mono text-xs p-2.5 bg-zinc-50 border border-zinc-300 focus:border-cobalt-600 focus:bg-white focus:outline-none"
                    />
                  </div>

                  <button
                    onClick={() => runCryptoLab()}
                    disabled={cryptoLoading}
                    className="w-full py-2.5 px-4 bg-cobalt-600 hover:bg-cobalt-700 disabled:bg-zinc-300 text-white font-mono text-xs uppercase tracking-wider font-semibold flex items-center justify-center gap-2 transition-colors"
                  >
                    <Binary className="w-3.5 h-3.5" />
                    {cryptoLoading ? "Computing Syndrome & MAC..." : "Execute Crypto & ECC Verification"}
                  </button>

                  {cryptoError && (
                    <div className="p-3 bg-zinc-100 border-l-2 border-obsidian text-xs font-mono text-obsidian">
                      {cryptoError}
                    </div>
                  )}
                </div>

                {/* Right Output Panel */}
                <div className="lg:col-span-7 border border-zinc-200 bg-white p-5">
                  {!cryptoResult ? (
                    <div className="h-full min-h-[380px] flex flex-col items-center justify-center text-center p-6 border border-dashed border-zinc-200 bg-zinc-50/50">
                      <Binary className="w-8 h-8 text-cobalt-600 mb-3" />
                      <p className="font-mono text-xs uppercase tracking-wider text-obsidian font-semibold">
                        Ready for Error-Correction & Cipher Verification
                      </p>
                      <p className="text-xs text-zinc-500 max-w-md mt-1">
                        Execute the simulation to inspect Hamming(7,4) parity encoding, syndrome error localization, HMAC-SHA256 tamper rejection, and modern protocol comparisons.
                      </p>
                    </div>
                  ) : (
                    <div className="space-y-5">
                      {/* Hamming(7,4) Bit Grid */}
                      <div className="border border-zinc-200 p-4 bg-zinc-50 space-y-3">
                        <div className="flex items-center justify-between">
                          <span className="font-mono text-xs font-bold uppercase text-obsidian">
                            Hamming(7,4) Syndrome Decoding
                          </span>
                          <span className="px-2 py-0.5 bg-obsidian text-white font-mono text-[11px] border-l-2 border-cobalt-600">
                            {cryptoResult.hamming.detected_error_position === 0
                              ? "SYNDROME 000 · CLEAN CHANNEL"
                              : `SYNDROME ${cryptoResult.hamming.syndrome_bits} · FIXED BIT ${cryptoResult.hamming.detected_error_position}`}
                          </span>
                        </div>

                        <div className="grid grid-cols-7 gap-1.5 text-center font-mono">
                          {cryptoResult.hamming.bit_labels.map((lbl: string, idx: number) => {
                            const pos = idx + 1;
                            const isFlipped = cryptoResult.hamming.detected_error_position === pos;
                            return (
                              <div
                                key={lbl}
                                className={`p-2 border ${
                                  isFlipped
                                    ? "bg-obsidian text-white border-cobalt-600"
                                    : "bg-white text-obsidian border-zinc-200"
                                }`}
                              >
                                <span className={`text-[10px] block ${isFlipped ? "text-cobalt-500" : "text-zinc-400"}`}>
                                  B{pos} ({lbl})
                                </span>
                                <span className="text-sm font-bold">
                                  {cryptoResult.hamming.received_bits[idx]}
                                </span>
                              </div>
                            );
                          })}
                        </div>

                        <div className="flex flex-wrap justify-between text-xs font-mono text-zinc-700 pt-1">
                          <span>
                            Encoded: <strong>{cryptoResult.hamming.encoded_bits.join("")}</strong>
                          </span>
                          <span>
                            Recovered Nibble:{" "}
                            <strong className="text-cobalt-700">{cryptoResult.hamming.recovered_nibble}</strong>
                          </span>
                        </div>
                      </div>

                      {/* HMAC-SHA256 Verification Status */}
                      <div className="border border-zinc-200 p-4 space-y-2.5">
                        <div className="flex items-center justify-between">
                          <span className="font-mono text-xs font-bold uppercase text-obsidian">
                            HMAC-SHA256 Authentication Status
                          </span>
                          <span
                            className={`px-2.5 py-0.5 font-mono text-[11px] font-bold uppercase ${
                              cryptoResult.crypto.integrity_verified
                                ? "bg-cobalt-50 text-cobalt-700 border border-cobalt-600/40"
                                : "bg-obsidian text-white border-l-4 border-cobalt-600"
                            }`}
                          >
                            {cryptoResult.crypto.integrity_verified
                              ? "AUTHENTIC · TAG MATCH"
                              : "TAMPER DETECTED · MAC REJECTED"}
                          </span>
                        </div>
                        <div className="font-mono text-[11px] space-y-1 bg-zinc-50 p-2.5 border border-zinc-200 break-all">
                          <div>
                            <span className="text-zinc-500">Expected HMAC: </span>
                            <span className="text-obsidian">{cryptoResult.crypto.hmac_sha256_tag}</span>
                          </div>
                          <div>
                            <span className="text-zinc-500">Received HMAC: </span>
                            <span className="text-cobalt-700">{cryptoResult.crypto.candidate_hmac}</span>
                          </div>
                        </div>
                      </div>

                      {/* Cryptographic Protocol Matrix */}
                      <div>
                        <span className="text-[11px] font-mono uppercase tracking-wider text-zinc-500 block mb-2">
                          Cryptographic Protocol Security Architecture
                        </span>
                        <div className="border border-zinc-200 divide-y divide-zinc-200">
                          {cryptoResult.protocols?.map((proto: any) => (
                            <div key={proto.layer} className="p-3 text-xs space-y-0.5">
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <span className="font-mono font-semibold text-obsidian">{proto.primitive}</span>
                                <span className="font-mono text-[10px] px-2 py-0.5 bg-zinc-100 text-zinc-600 uppercase">
                                  {proto.layer}
                                </span>
                              </div>
                              <p className="text-zinc-600">{proto.soc_relevance}</p>
                            </div>
                          ))}
                        </div>
                      </div>

                      <div className="pt-2 border-t border-zinc-200 flex justify-between text-[11px] font-mono text-zinc-500">
                        <span>{cryptoResult.telemetry?.engine}</span>
                        <span>{cryptoResult.telemetry?.latency_ms} ms</span>
                      </div>
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        )}

        {/* =============================================================== */}
        {/* TAB 02: INTERACTIVE CV & 16 VERIFIED CREDENTIALS                */}
        {/* =============================================================== */}
        {activeTab === "cv" && (
          <div className="space-y-8">
            <div className="border border-zinc-200 p-6 sm:p-8 bg-white">
              <div className="flex flex-col md:flex-row md:items-end justify-between gap-4 border-b border-zinc-200 pb-6">
                <div>
                  <span className="font-mono text-xs text-cobalt-600 uppercase tracking-widest block mb-1">
                    Curriculum Vitae
                  </span>
                  <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-obsidian">
                    Pee Jay Myles Manuel
                  </h1>
                  <p className="text-sm text-zinc-600 mt-1">
                    Security Operations Center (SOC) Analyst Intern · Bachelor of Science in Computer Science (BSCS), Adamson University
                  </p>
                </div>
                <div className="font-mono text-xs text-zinc-600 space-y-1 md:text-right">
                  <div>Metro Manila, Philippines</div>
                  <div>Adamson University · Class of 2027</div>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-6 pt-6">
                <div>
                  <h2 className="font-mono text-xs uppercase tracking-wider text-zinc-500 mb-2">
                    Network & Infrastructure
                  </h2>
                  <p className="text-xs text-zinc-800 leading-relaxed">
                    TCP/IP, OSI Model, Subnetting, VLAN Segmentation, Routing, VPNs, Hypervisors, DNS/SPF/DKIM/DMARC Forensics
                  </p>
                </div>
                <div>
                  <h2 className="font-mono text-xs uppercase tracking-wider text-zinc-500 mb-2">
                    Security & Governance
                  </h2>
                  <p className="text-xs text-zinc-800 leading-relaxed">
                    IT Risk Assessment, Threat Triage, AES-256-GCM / RSA / ECC (Curve25519) / TLS 1.3 / IPsec / HMAC, Hamming ECC, R.A. 10173 Data Privacy
                  </p>
                </div>
                <div>
                  <h2 className="font-mono text-xs uppercase tracking-wider text-zinc-500 mb-2">
                    Scripting & SOC Tooling
                  </h2>
                  <p className="text-xs text-zinc-800 leading-relaxed">
                    Linux CLI, Bash, PowerShell Defensive Scripting, Python (FastAPI), SQL (MySQL/SQL Server), Git, Jira Incident Workflows
                  </p>
                </div>
              </div>
            </div>

            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2">
                  <Award className="w-4 h-4 text-cobalt-600" />
                  <h2 className="font-mono text-sm font-semibold uppercase tracking-wider text-obsidian">
                    Verified Credentials ({filteredCerts.length})
                  </h2>
                </div>
                <div className="flex gap-1.5">
                  {["All", "Security & Infra", "Agile & Jira Ops"].map((cat) => (
                    <button
                      key={cat}
                      onClick={() => setCertFilter(cat)}
                      className={`px-3 py-1 text-xs font-mono border ${
                        certFilter === cat
                          ? "bg-obsidian text-white border-obsidian"
                          : "bg-white text-zinc-600 border-zinc-200 hover:border-zinc-400"
                      }`}
                    >
                      {cat}
                    </button>
                  ))}
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {filteredCerts.map((cert) => (
                  <div
                    key={cert.id}
                    className="border border-zinc-200 p-4 bg-white hover:border-cobalt-600 transition-colors flex items-start justify-between gap-4"
                  >
                    <div>
                      <span className="text-[10px] font-mono uppercase tracking-wider text-cobalt-600 block mb-0.5">
                        {cert.category} · {cert.date}
                      </span>
                      <h3 className="text-sm font-semibold text-obsidian">{cert.title}</h3>
                      <p className="text-xs text-zinc-500 mt-0.5">{cert.issuer}</p>
                    </div>
                    <span className="font-mono text-[11px] px-2 py-1 bg-zinc-100 text-zinc-700 border border-zinc-200 shrink-0">
                      {cert.id}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {/* TAB 03: PORTFOLIO PROJECTS */}
        {activeTab === "projects" && (
          <div className="space-y-6">
            <div className="border-b border-zinc-200 pb-4">
              <span className="font-mono text-xs text-cobalt-600 uppercase tracking-wider">
                Engineering & Security Archive
              </span>
              <h1 className="text-2xl font-bold tracking-tight text-obsidian mt-1">
                Selected Systems, Security & AI Projects
              </h1>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
              {PROJECTS.map((p) => (
                <div
                  key={p.code}
                  className="border border-zinc-200 bg-white p-5 flex flex-col justify-between hover:border-obsidian transition-colors"
                >
                  <div>
                    <div className="flex items-center justify-between mb-2">
                      <span className="font-mono text-xs text-cobalt-600 font-semibold">{p.code}</span>
                      <Cpu className="w-4 h-4 text-zinc-400" />
                    </div>
                    <h2 className="text-base font-semibold text-obsidian">{p.title}</h2>
                    <p className="text-xs text-zinc-600 mt-2 leading-relaxed">{p.summary}</p>
                  </div>

                  <div className="mt-4 pt-4 border-t border-zinc-100 space-y-3">
                    <div className="flex flex-wrap gap-1.5">
                      {p.stack.map((tech) => (
                        <span
                          key={tech}
                          className="px-2 py-0.5 bg-zinc-100 text-zinc-700 font-mono text-[11px]"
                        >
                          {tech}
                        </span>
                      ))}
                    </div>

                    {(p.repoUrl || p.liveUrl || p.labTool) && (
                      <div className="flex flex-wrap items-center gap-3 pt-1 font-mono text-xs">
                        {p.liveUrl && (
                          <a
                            href={p.liveUrl}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex items-center gap-1 text-cobalt-600 hover:text-cobalt-700 font-semibold"
                          >
                            Live Command Center <ExternalLink className="w-3 h-3" />
                          </a>
                        )}
                        {p.labTool && (
                          <button
                            type="button"
                            onClick={() => {
                              setActiveTool(p.labTool);
                              setActiveTab("lab");
                            }}
                            className="inline-flex items-center gap-1 text-cobalt-600 hover:text-cobalt-700 font-semibold"
                          >
                            Launch Live Lab <Play className="w-3 h-3" />
                          </button>
                        )}
                        {p.repoUrl && (
                          <a
                            href={p.repoUrl}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex items-center gap-1 text-zinc-600 hover:text-obsidian"
                          >
                            GitHub Source <ExternalLink className="w-3 h-3" />
                          </a>
                        )}
                      </div>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* =============================================================== */}
        {/* TAB 04: ARCHITECTURE & BENCHMARK DOCUMENTATION                  */}
        {/* =============================================================== */}
        {activeTab === "docs" && (
          <div className="max-w-4xl space-y-6">
            <div className="border-b border-zinc-200 pb-4">
              <span className="font-mono text-xs text-cobalt-600 uppercase tracking-wider">
                Technical Documentation
              </span>
              <h1 className="text-2xl font-bold tracking-tight text-obsidian mt-1">
                System Architecture, Guardrails & SOC Evaluation Methodology
              </h1>
            </div>

            <div className="border border-zinc-200 p-5 bg-zinc-50 space-y-2">
              <h2 className="font-mono text-xs font-bold uppercase tracking-wider text-obsidian">
                01. Hybrid Detection & Cryptographic Pipeline
              </h2>
              <p className="text-xs text-zinc-700 leading-relaxed">
                Pure LLM security wrappers suffer from hallucinated verdicts and inconsistent formatting. Every module in this workbench executes deterministic Python logic first—validating SPF/DKIM/DMARC alignment, IDN punycode domains, URLhaus threat feeds, batch OSV.dev CVE advisories, Hamming(7,4) syndrome vectors, and HMAC-SHA256 digests—before invoking Gemini 2.5 Flash under a strict JSON schema.
              </p>
            </div>

            <div className="border border-zinc-200 p-5 bg-white space-y-2">
              <h2 className="font-mono text-xs font-bold uppercase tracking-wider text-obsidian">
                02. Defensive Guardrails & Safe Hosting Compliance
              </h2>
              <ul className="text-xs text-zinc-700 space-y-1.5 list-disc list-inside">
                <li>
                  <strong>IOC Defanging:</strong> Extracted URLs and domains are converted to <code className="font-mono bg-zinc-100 px-1">hxxp://</code> and <code className="font-mono bg-zinc-100 px-1">[.]</code> notation to prevent accidental analyst clicks.
                </li>
                <li>
                  <strong>Passive Vulnerability Auditing:</strong> Evaluates dependency manifests via OSV.dev and static Dockerfile policies rather than active port/exploit scanning.
                </li>
                <li>
                  <strong>Constant-Time MAC Comparison:</strong> Uses <code className="font-mono bg-zinc-100 px-1">hmac.compare_digest()</code> to prevent timing side-channel leaks during integrity checks.
                </li>
              </ul>
            </div>

            <div className="border border-zinc-200 p-5 bg-white space-y-3">
              <h2 className="font-mono text-xs font-bold uppercase tracking-wider text-obsidian">
                03. Quantitative Evaluation Framework (Inspired by DALUMAT)
              </h2>
              <p className="text-xs text-zinc-700 leading-relaxed">
                Validate both scanners against a labeled benchmark dataset (30 phishing vs. 30 legitimate emails; 20 vulnerable vs. clean dependency manifests) and publish:
              </p>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 font-mono text-xs">
                <div className="p-3 bg-zinc-50 border border-zinc-200">
                  <span className="text-[10px] text-zinc-500 block">METRIC 01</span>
                  <span className="font-semibold text-obsidian">Precision & Recall</span>
                </div>
                <div className="p-3 bg-zinc-50 border border-zinc-200">
                  <span className="text-[10px] text-zinc-500 block">METRIC 02</span>
                  <span className="font-semibold text-obsidian">F1-Score</span>
                </div>
                <div className="p-3 bg-zinc-50 border border-zinc-200">
                  <span className="text-[10px] text-zinc-500 block">METRIC 03</span>
                  <span className="font-semibold text-obsidian">False Positive Rate</span>
                </div>
                <div className="p-3 bg-zinc-50 border border-zinc-200">
                  <span className="text-[10px] text-zinc-500 block">METRIC 04</span>
                  <span className="font-semibold text-obsidian">Median Latency (ms)</span>
                </div>
              </div>
            </div>
          </div>
        )}
      </main>

      {/* Minimalist Footer */}
      <footer className="border-t border-zinc-200 py-5 px-4 sm:px-6 text-xs font-mono text-zinc-500">
        <div className="max-w-6xl mx-auto flex flex-col sm:flex-row items-center justify-between gap-3">
          <span>PEE JAY MYLES MANUEL · SOC ANALYST PORTFOLIO</span>
          <div className="flex items-center gap-4">
            <a
              href="https://github.com/ALPHAxBAIT"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 text-zinc-600 hover:text-cobalt-600 transition-colors"
            >
              GITHUB <ExternalLink className="w-3 h-3" />
            </a>
            <span className="text-zinc-300">|</span>
            <a
              href="https://www.linkedin.com/in/pee-jay-myles-manuel-4480a8453"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 text-zinc-600 hover:text-cobalt-600 transition-colors"
            >
              LINKEDIN <ExternalLink className="w-3 h-3" />
            </a>
          </div>
        </div>
      </footer>
    </div>
  );
}