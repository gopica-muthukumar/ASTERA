"use client";

import { useEffect, useState } from "react";
import { motion, useMotionValue, useReducedMotion, useSpring } from "framer-motion";

export function CursorMotion() {
  const reducedMotion = useReducedMotion();
  const [visible, setVisible] = useState(false);
  const [interactive, setInteractive] = useState(false);
  const x = useMotionValue(-100);
  const y = useMotionValue(-100);
  const springX = useSpring(x, { damping: 24, stiffness: 260, mass: 0.35 });
  const springY = useSpring(y, { damping: 24, stiffness: 260, mass: 0.35 });

  useEffect(() => {
    const finePointer = window.matchMedia("(pointer: fine)");
    if (!finePointer.matches || reducedMotion) return;

    const move = (event: PointerEvent) => {
      x.set(event.clientX);
      y.set(event.clientY);
      setVisible(true);
      const target = event.target;
      setInteractive(target instanceof Element && Boolean(target.closest("button, a, input, select, textarea, [role='button']")));
    };
    const leave = () => setVisible(false);
    window.addEventListener("pointermove", move, { passive: true });
    document.documentElement.addEventListener("pointerleave", leave);
    return () => {
      window.removeEventListener("pointermove", move);
      document.documentElement.removeEventListener("pointerleave", leave);
    };
  }, [reducedMotion, x, y]);

  if (reducedMotion) return null;

  return (
    <motion.div
      aria-hidden="true"
      className={`cursor-follower ${visible ? "cursor-visible" : ""} ${interactive ? "cursor-interactive" : ""}`}
      style={{ x: springX, y: springY }}
    >
      <span className="cursor-follower__ring" />
      <span className="cursor-follower__dot" />
    </motion.div>
  );
}
