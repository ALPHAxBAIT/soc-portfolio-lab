import type { Metadata } from "next";
import { Inter, JetBrains_Mono } from "next/font/google";
import "./globals.css";

const inter = Inter({ subsets: ["latin"], variable: "--font-inter" });
const mono = JetBrains_Mono({ subsets: ["latin"], variable: "--font-mono" });

export const metadata: Metadata = {
  title: "Pee Jay Myles Manuel | SOC Analyst Portfolio & Live AI Triage Lab",
  description:
    "Security Operations Center (SOC) Analyst portfolio featuring live AI Phishing Triage, OSV.dev Vulnerability Scanner, verified credentials, and systems engineering projects.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={`${inter.variable} ${mono.variable}`}>
      <body className="min-h-screen bg-white text-obsidian selection:bg-cobalt-600 selection:text-white">
        {children}
      </body>
    </html>
  );
}