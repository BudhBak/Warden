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
          "18%": { transform: "translateX(-3px) scale(1.04) rotate(-2deg)" },
          "34%": { transform: "translateX(3px) scale(1.06) rotate(1.5deg)" },
          "52%": { transform: "translateX(-2px) scale(1.02) rotate(-1deg)" },
          "100%": { transform: "scale(0.97) rotate(1deg)" },
        },
        // M8 motion: every keyframe moves only transform/opacity (compositor-only), except `draw` (SVG strokes)
        fill: { "0%": { transform: "scaleX(0)" }, "100%": { transform: "scaleX(1)" } },
        tick: { "0%": { transform: "scale(1)" }, "45%": { transform: "scale(1.35)" }, "100%": { transform: "scale(1)" } },
        stamp: {
          "0%": { opacity: "0", transform: "scale(1.5)" },
          "55%": { opacity: "1", transform: "scale(0.96)" },
          "100%": { opacity: "1", transform: "scale(1)" },
        },
        flash: { "0%": { opacity: "1" }, "100%": { opacity: "0" } },
        sweep: { "0%": { transform: "translateX(-100%)" }, "100%": { transform: "translateX(100%)" } },
        draw: { "0%": { strokeDashoffset: "1" }, "100%": { strokeDashoffset: "0" } },
        pop: { "0%": { opacity: "0", transform: "translateY(-6px) scale(0.98)" }, "100%": { opacity: "1", transform: "none" } },
        fade: { "0%": { opacity: "0" }, "100%": { opacity: "1" } },
        slidein: { "0%": { opacity: "0", transform: "translateX(-8px)" }, "100%": { opacity: "1", transform: "none" } },
      },
      animation: {
        pulse2: "pulse2 1.2s ease-in-out infinite",
        beam: "beam 1.6s linear infinite",
        arrive: "arrive 180ms cubic-bezier(.2,.8,.2,1) both",
        shatter: "shatter 520ms cubic-bezier(.2,.8,.2,1) both",
        fill: "fill 520ms cubic-bezier(.2,.8,.2,1) both",
        tick: "tick 360ms cubic-bezier(.2,.8,.2,1) both",
        stamp: "stamp 420ms cubic-bezier(.2,.8,.2,1) both",
        flash: "flash 900ms ease-out both",
        sweep: "sweep 900ms cubic-bezier(.4,0,.2,1) both",
        draw: "draw 600ms cubic-bezier(.2,.8,.2,1) both",
        pop: "pop 160ms cubic-bezier(.2,.8,.2,1) both",
        fade: "fade 160ms ease-out both",
        slidein: "slidein 260ms cubic-bezier(.2,.8,.2,1) both",
      },
    },
  },
  plugins: [],
};
export default config;
