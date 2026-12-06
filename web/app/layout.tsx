import type { Metadata, Viewport } from "next";
import { JetBrains_Mono, Space_Grotesk } from "next/font/google";
import { CommandPalette } from "@/components/command-palette";
import { Header } from "@/components/shell";
import { StatusBar } from "@/components/status-bar";
import { WakeBanner } from "@/components/wake-banner";
import "./globals.css";

const grotesk = Space_Grotesk({ subsets: ["latin"], variable: "--font-grotesk", display: "swap" });
const mono = JetBrains_Mono({ subsets: ["latin"], variable: "--font-mono", display: "swap" });

export const metadata: Metadata = {
  title: "WARDEN",
  description: "pytest said PASS. WARDEN said FAIL, and proved it.",
};

export const viewport: Viewport = { themeColor: "#06070A", colorScheme: "dark" };

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={`dark ${grotesk.variable} ${mono.variable}`}>
      <body className="min-h-dvh bg-canvas font-sans text-ui text-fg">
        <div className="sticky top-0 z-40 border-b border-line bg-canvas/90 backdrop-blur-[2px]">
          <Header />
          <StatusBar />
          <WakeBanner />
        </div>
        <main className="mx-auto w-full max-w-shell px-4 py-5 md:px-6">{children}</main>
        <CommandPalette />
      </body>
    </html>
  );
}
