import { useEffect, useRef } from 'react';
import LocomotiveScroll from 'locomotive-scroll';

/**
 * Integrates Locomotive Scroll v5 (Lenis smooth inertia scrolling) cleanly with React view switches.
 * Scrollable sub-containers (tables, drawers, modals) should include `data-lenis-prevent`.
 */
export function useLocomotiveScroll(pageKey: string) {
  const scrollInstance = useRef<LocomotiveScroll | null>(null);

  useEffect(() => {
    const prefersReduced =
      typeof window !== 'undefined' &&
      window.matchMedia &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (prefersReduced) return;

    const loco = new LocomotiveScroll({
      autoStart: true,
      lenisOptions: {
        lerp: 0.1,
        duration: 1.0,
        smoothWheel: true,
        wheelMultiplier: 0.95,
      },
    });
    scrollInstance.current = loco;

    return () => {
      loco.destroy();
      scrollInstance.current = null;
    };
  }, []);

  useEffect(() => {
    const loco = scrollInstance.current;
    if (!loco) return;
    // Scroll back to top smoothly on view change and recalc container bounds
    loco.scrollTo(0, { immediate: true });
    const t = window.setTimeout(() => loco.resize(), 180);
    return () => window.clearTimeout(t);
  }, [pageKey]);
}
