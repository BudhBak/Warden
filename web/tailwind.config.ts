import type { Config } from "tailwindcss";

const config: Config = {
  content: ["./app/**/*.{ts,tsx}", "./components/**/*.{ts,tsx}", "./lib/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        bg: "#0a0b0d",
        panel: "#111317",
        line: "#22252b",
        fg: "#e6e8eb",
        muted: "#8b919a",
        pass: "#22c55e",
        fail: "#ef4444",
        warn: "#f59e0b",
        exact: "#a78bfa",
        info: "#38bdf8",
      },
      fontFamily: {
        sans: ["var(--font-geist-sans)", "ui-sans-serif", "system-ui", "sans-serif"],
        mono: ["var(--font-geist-mono)", "JetBrains Mono", "ui-monospace", "monospace"],
      },
      keyframes: {
        pulseRing: {
          "0%, 100%": { opacity: "1" },
          "50%": { opacity: "0.35" },
        },
      },
      animation: { pulseRing: "pulseRing 1.2s ease-in-out infinite" },
    },
  },
  plugins: [],
};
export default config;
