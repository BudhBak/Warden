import type { Config } from "tailwindcss";

// Tokens: docs/UI_DESIGN_SYSTEM.md §2. Four signals, each with exactly one meaning.
const config: Config = {
  content: ["./app/**/*.{ts,tsx}", "./components/**/*.{ts,tsx}", "./lib/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        canvas: "#06070A",
        pane: "#0C0E14",
        raised: "#121620",
        line: "rgba(255,255,255,0.08)",
        line2: "rgba(255,255,255,0.14)",
        fg: "#E8EAF0",
        muted: "#8A91A3",
        faint: "#5B6275",
        pass: "#10B981",
        fail: "#F43F5E",
        warn: "#F59E0B",
        beam: "#38BDF8",
      },
      fontFamily: {
        sans: ["var(--font-grotesk)", "ui-sans-serif", "system-ui", "sans-serif"],
        display: ["var(--font-grotesk)", "ui-sans-serif", "system-ui", "sans-serif"],
        mono: ["var(--font-mono)", "ui-monospace", "SFMono-Regular", "monospace"],
      },
      fontSize: {
        label: ["11px", { lineHeight: "16px", letterSpacing: "0.08em" }],
        code: ["12px", { lineHeight: "20px" }],
        ui: ["13px", { lineHeight: "20px" }],
      },
      borderRadius: { pane: "6px", tag: "4px" },
      maxWidth: { shell: "1680px" },
      keyframes: {
        pulse2: { "0%, 100%": { opacity: "1" }, "50%": { opacity: "0.3" } },
        beam: { "0%": { transform: "translateX(-100%)" }, "100%": { transform: "translateX(400%)" } },
        arrive: { "0%": { opacity: "0", transform: "translateY(4px)" }, "100%": { opacity: "1", transform: "none" } },
        shatter: {
          "0%": { transform: "scale(1) rotate(0)" },
          "40%": { transform: "scale(1.06) rotate(-2deg)" },
          "100%": { transform: "scale(0.97) rotate(1deg)" },
        },
      },
      animation: {
        pulse2: "pulse2 1.2s ease-in-out infinite",
        beam: "beam 1.6s linear infinite",
        arrive: "arrive 180ms cubic-bezier(.2,.8,.2,1) both",
        shatter: "shatter 420ms cubic-bezier(.2,.8,.2,1) both",
      },
    },
  },
  plugins: [],
};
export default config;
