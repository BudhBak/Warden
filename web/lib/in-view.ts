// Scroll choreography without a library: IntersectionObserver flips a flag, CSS does the motion (transform/opacity
// only, so it stays on the compositor). The flag starts false on the server and the client alike: no hydration drift.
import { useEffect, useRef, useState, type RefObject } from "react";

export function useInView<T extends Element>(
  { once = true, margin = "0px 0px -12% 0px", threshold = 0.15 }: { once?: boolean; margin?: string; threshold?: number } = {},
): [RefObject<T | null>, boolean] {
  const ref = useRef<T>(null);
  const [inView, setInView] = useState(false);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    if (typeof IntersectionObserver === "undefined") {
      setInView(true);
      return;
    }
    const io = new IntersectionObserver(
      ([e]) => {
        if (!e) return;
        if (e.isIntersecting) {
          setInView(true);
          if (once) io.disconnect();
        } else if (!once) setInView(false);
      },
      { rootMargin: margin, threshold },
    );
    io.observe(el);
    return () => io.disconnect();
  }, [once, margin, threshold]);
  return [ref, inView];
}

export function reducedMotion(): boolean {
  return typeof window !== "undefined" && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}
